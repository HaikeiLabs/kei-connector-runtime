package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// A tokenless owner call is decided with the owner's verified subject.groups,
// also when the bundle has no identities.
func TestTokenlessOwnerSocketAuthorizesAGroupPermitNamingTheConnector(t *testing.T) {
	policybundle.SetV2SchemaValidator(runtimeV2SchemaValidator(t))
	now := time.Now().UTC()
	var doc map[string]any
	if err := json.Unmarshal(v2SharedCredentialReleaseBundle(t, now, "repos/owner/name"), &doc); err != nil {
		t.Fatal(err)
	}
	doc["subject"] = map[string]any{"user_id": "user-alice", "groups": []string{"autogroup:admin", "autogroup:member", "mail"}}
	doc["identities"] = []any{}
	policy := doc["policy_set"].(map[string]any)["tool_policies"].([]any)[0].(map[string]any)
	policy["selector"] = map[string]any{"source_principal": "group:mail", "tool": "github.read_repo", "connector_id": "conn-fixture-0001"}
	bundle, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}

	cfg := testPolicyConfig{policyStateDir: t.TempDir()}
	local := NewLocalPDP(cfg, nil)
	defer local.Close()
	local.SetTokenlessOwnerSession(true)
	identity := &Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001"), AgentID: "agent-fixture-0001"}
	local.SetIdentity(identity)
	store, err := policybundle.OpenStore(cfg.PolicyStateDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(bundle, identity.ID, identity.OrgID, *identity.WorkspaceID, now); err != nil {
		t.Fatal(err)
	}
	local.AfterSync(nil)
	h := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })

	for _, tc := range []struct{ name, target, decision, reason string }{
		{"the named connector", `,"connector":{"connector_id":"conn-fixture-0001","capability":"repository.read"},"resource":"repos/owner/name"`, "permit", ""},
		{"an undeclared capability", `,"connector":{"connector_id":"conn-fixture-0001","capability":"github.repos.get"},"resource":"repos/owner/name"`, "deny", "capability_not_registered"},
		{"no connector", ``, "deny", "no_matching_policy"},
		{"no connector, with a resource", `,"resource":"repos/owner/name"`, "deny", "no_matching_policy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/authorize", strings.NewReader(`{"schema":"kei.authorize-request/v1","tool":"github.read_repo"`+tc.target+`}`)))
			var got socketAuthorizeResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Decision != tc.decision || got.ReasonCode != tc.reason {
				t.Fatalf("status %d, response %s, want %s/%s", rec.Code, rec.Body, tc.decision, tc.reason)
			}
		})
	}
}
