package connectorruntime

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// The control plane sends a deny on an agent's group as the same policy with
// the source "*" or agent:<id>, next to the users' permit. Every evaluator must
// accept that bundle and let the deny win for that agent, and only for it.
func TestAgentDenySourcesBeatAUsersPermit(t *testing.T) {
	const agentA, agentB = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
	const principal = "33333333-3333-4333-8333-333333333333"
	now := time.Now().UTC().Truncate(time.Second)
	at := now.Add(time.Second)
	for _, tc := range []struct {
		name    string
		sources []string // of the deny
		denied  map[string]bool
	}{
		{"the group only", []string{"group:agents"}, nil},
		{"one agent", []string{"group:agents", "agent:" + agentA}, map[string]bool{agentA: true}},
		{"every agent", []string{"*"}, map[string]bool{agentA: true, agentB: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			scope := map[string]any{"org_id": nil, "workspace_id": nil, "agent_id": nil}
			rows := func(target map[string]any) []any {
				row := func(id, effect, source string) any {
					selector := map[string]any{"source_principal": source}
					for k, v := range target {
						selector[k] = v
					}
					return map[string]any{"policy_id": id, "name": id, "effect": effect, "priority": 0, "scope": scope, "selector": selector}
				}
				var out []any
				for _, source := range tc.sources {
					out = append(out, row("deny", "deny", source))
				}
				return append(out, row("permit", "permit", "group:users"))
			}
			harness := []any{}
			for _, target := range []string{"shell:git push", "mcp:mail.send", "path:/work/**"} {
				row := func(id, action, source string) any {
					return map[string]any{"policy_id": id, "name": id, "src_pattern": source, "dst_pattern": target, "action": action, "priority": 0, "scope": scope}
				}
				for _, source := range tc.sources {
					harness = append(harness, row("deny", "deny", source))
				}
				harness = append(harness, row("permit", "permit", "group:users"))
			}
			emptyObject := map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
			decide := func(agent string) map[string]policybundle.Decision {
				raw, err := json.Marshal(map[string]any{
					"schema": "kei.policy-bundle/v2", "issuer": policybundle.Issuer, "bundle_id": "b-1", "bundle_version": 1, "policy_revision": 1,
					"issued_at": now, "not_after": now.Add(time.Hour), "audience": map[string]any{"installation_id": "inst", "org_id": "org", "workspace_id": "ws"},
					"subject_resolution": map[string]any{"mode": "bundle", "max_cache_seconds": 60}, "agent_connector_bindings": []any{},
					"refresh": map[string]any{"poll_interval_seconds": 60, "stale_after_seconds": 300},
					"identities": []any{
						map[string]any{"source": "discord", "external_id": "d1", "user_id": "u1", "status": "linked", "groups": []string{"users"}, "org_roles": []string{"member"}},
						map[string]any{"subject_type": "service_principal", "service_principal_id": principal, "service_principal_name": "bot", "agent_id": agent, "groups": []string{"users"}, "subject_token": "fake-token", "expire_time": now.Add(time.Hour)},
					},
					"policy_set": map[string]any{"schema": "kei.policy-set/v2", "org_id": "org", "workspace_id": "ws", "match_semantics": "kei.match/v2",
						"evaluation": map[string]any{"precedence": []string{"priority_desc", "deny_before_permit", "policy_id_asc"}, "checks": "per_capability_first_match_and", "default": "deny"},
						"tools": []any{
							map[string]any{"name": "local_tool", "source": "harness", "operation_class": "read", "route": map[string]any{"harness_executor": map[string]any{"executor": "pi", "registration": "r"}}},
							map[string]any{"name": "acme_frob", "source": "acme", "operation_class": "write", "route": map[string]any{"connector_binding": map[string]any{"connector_id": "c-2"}}, "required_capabilities": []string{"acme.frob"},
								"plan": map[string]any{"args_schema": emptyObject, "context_schema": emptyObject, "operations": []any{map[string]any{"id": "op", "capability": "acme.frob", "provider_resource_template": "widgets", "provider_input": map[string]any{}}}}},
						},
						"checks":                  rows(map[string]any{"tool": "acme_frob", "source": "acme", "connector_id": "c-2", "capability": "acme.frob"}),
						"tool_policies":           rows(map[string]any{"tool": "local_tool", "connector_id": "c-1"}),
						"harness_match_semantics": "kei.harness-match/v1", "harness_policies": harness},
				})
				if err != nil {
					t.Fatal(err)
				}
				v, err := policybundle.ValidateV2(raw, "inst", "org", "ws", 0, at)
				if err != nil {
					t.Fatalf("bundle rejected: %v", err)
				}
				tool, ok := v.V2ConnectorTool("acme_frob", at)
				if !ok {
					t.Fatal("acme_frob is not a connector tool")
				}
				ops, err := policybundle.BuildV2Operations(tool, "c-2", []byte("{}"), nil)
				if err != nil {
					t.Fatal(err)
				}
				out := map[string]policybundle.Decision{}
				for who, s := range map[string]*policybundle.SessionSubject{
					"person":            {UserID: "u1", Source: "discord", ExternalID: "d1", Status: policybundle.SubjectLinked},
					"service principal": {UserID: principal, Source: "service_principal", ExternalID: principal, Status: policybundle.SubjectLinked},
				} {
					out[who+" tool"] = v.EvaluateV2HarnessToolForTarget("local_tool", agent, "c-1", "", "", s, at)
					out[who+" release"] = v.EvaluateV2HarnessToolRelease("local_tool", agent, "c-1", "", "", s, at)
					out[who+" plan"] = v.EvaluateV2Plan("acme_frob", agent, s, ops, at)
					out[who+" shell"] = v.EvaluateV2Shell([]string{"git", "push"}, agent, s, at)
					out[who+" mcp"] = v.EvaluateV2MCP("mail", "send", agent, "pi", s, at)
					out[who+" path"] = v.EvaluateV2HarnessPath("/work/x", agent, s, at)
				}
				return out
			}
			for _, agent := range []string{agentA, agentB} {
				for call, d := range decide(agent) {
					if tc.denied[agent] && (d.Outcome != "deny" || d.ReasonCode != "policy_deny" || d.PolicyID != "deny") {
						t.Errorf("agent %.4s: %s = %+v, want the deny", agent, call, d)
					}
					if !tc.denied[agent] && d.Outcome != "allow" {
						t.Errorf("agent %.4s: %s = %+v, want allow", agent, call, d)
					}
				}
			}
		})
	}
}
