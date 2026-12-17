package runtime_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// agentGroupDenyBundle is subjectV2Bundle with a user permit and a deny on the
// group "quarantine" for both the harness tool and a shell command. The user
// (user-alice) is not in quarantine; only the calling agent can be, through
// agent_group_memberships, which is set only when withMemberships is true.
func agentGroupDenyBundle(t *testing.T, withMemberships bool) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(subjectV2Bundle(t), &doc); err != nil {
		t.Fatal(err)
	}
	scope := map[string]any{"org_id": "org-fixture-0001", "workspace_id": "ws-fixture-0001", "agent_id": subjectTestAgent}
	set := doc["policy_set"].(map[string]any)
	set["tool_policies"] = []any{
		map[string]any{
			"policy_id": "p-tool-alice", "name": "alice web search", "effect": "permit", "priority": 10,
			"scope": scope, "selector": map[string]any{"source_principal": "user:user-alice", "source": "discord", "tool": "discord.web_search"},
		},
		map[string]any{
			"policy_id": "p-tool-deny-quarantine", "name": "quarantine web search", "effect": "deny", "priority": 10,
			"scope": scope, "selector": map[string]any{"source_principal": "group:quarantine", "source": "discord", "tool": "discord.web_search"},
		},
	}
	set["harness_policies"] = []any{
		map[string]any{"policy_id": "p-shell-alice", "name": "alice git status", "src_pattern": "user:user-alice", "dst_pattern": "shell:git status", "action": "permit", "priority": 10, "scope": scope},
		map[string]any{"policy_id": "p-shell-deny-quarantine", "name": "quarantine git status", "src_pattern": "group:quarantine", "dst_pattern": "shell:git status", "action": "deny", "priority": 10, "scope": scope},
	}
	if withMemberships {
		doc["agent_group_memberships"] = []any{
			map[string]any{"agent_id": subjectTestAgent, "groups": []string{"quarantine"}},
			map[string]any{"agent_id": "agent-fixture-0002", "groups": []string{}},
		}
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type socketDecision struct {
	Decision   string `json:"decision"`
	PolicyID   string `json:"policy_id"`
	ReasonCode string `json:"reason_code"`
}

func authorizeOverSocket(t *testing.T, h http.Handler, sessionID, body string) socketDecision {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", strings.NewReader(body))
	session.SetHeader(req, sessionID)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize status=%d body=%s", rec.Code, rec.Body.String())
	}
	var d socketDecision
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

const (
	agentGroupToolRequest  = `{"schema":"kei.authorize-request/v1","tool":"discord.web_search","framework":"discord"}`
	agentGroupShellRequest = `{"schema":"kei.authorize-request/v1","tool":"shell","framework":"pi","shell_command":"git status","tool_args_digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
)

// TestAuthorizeDeniesWhenCallingAgentIsInDeniedGroup is HAI-1273 end to end:
// the bundle passes the closed v2 schema, the session user holds a permit, and
// a deny on a group the calling agent belongs to still denies the tool call
// and the shell command.
func TestAuthorizeDeniesWhenCallingAgentIsInDeniedGroup(t *testing.T) {
	policybundle.SetV2SchemaValidator(subjectV2SchemaValidator(t))
	t.Cleanup(func() { policybundle.SetV2SchemaValidator(nil) })

	_, h := subjectRuntime(t, agentGroupDenyBundle(t, true))
	alice := startSubjectSession(t, h, "ext-alice")

	if got := authorizeOverSocket(t, h, alice, agentGroupToolRequest); got.Decision != "deny" || got.PolicyID != "p-tool-deny-quarantine" {
		t.Fatalf("tool: got %+v, want deny by p-tool-deny-quarantine", got)
	}
	if got := authorizeOverSocket(t, h, alice, agentGroupShellRequest); got.Decision != "deny" || got.PolicyID != "p-shell-deny-quarantine" {
		t.Fatalf("shell: got %+v, want deny by p-shell-deny-quarantine", got)
	}
}

// TestAuthorizeWithoutAgentGroupMembershipsIsUnchanged pins the old behavior:
// the same policies, but a bundle without agent_group_memberships, permit both
// calls by the user's own policy.
func TestAuthorizeWithoutAgentGroupMembershipsIsUnchanged(t *testing.T) {
	policybundle.SetV2SchemaValidator(subjectV2SchemaValidator(t))
	t.Cleanup(func() { policybundle.SetV2SchemaValidator(nil) })

	_, h := subjectRuntime(t, agentGroupDenyBundle(t, false))
	alice := startSubjectSession(t, h, "ext-alice")

	if got := authorizeOverSocket(t, h, alice, agentGroupToolRequest); got.Decision != "permit" || got.PolicyID != "p-tool-alice" {
		t.Fatalf("tool: got %+v, want permit by p-tool-alice", got)
	}
	if got := authorizeOverSocket(t, h, alice, agentGroupShellRequest); got.Decision != "permit" || got.PolicyID != "p-shell-alice" {
		t.Fatalf("shell: got %+v, want permit by p-shell-alice", got)
	}
}
