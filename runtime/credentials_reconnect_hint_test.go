package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

func TestReconnectHintSocketRelease(t *testing.T) {
	policybundle.SetV2SchemaValidator(runtimeV2SchemaValidator(t))
	now := time.Now().UTC()
	const connectorID = "11111111-1111-4111-8111-111111111111"
	const workspaceID = "22222222-2222-4222-8222-222222222222"
	for _, tc := range []struct{ hint, failure, contains, model string }{
		{"refresh_unavailable", "RECONNECT_REQUIRED", "Your access expired, and Kei has no permission to renew it.", "per_user"},
		{"refresh_rejected", "RECONNECT_REQUIRED", "The provider refused to renew your access.", "per_user"},
		{"scope_migration_required", "RECONNECT_REQUIRED", "This connector now needs different permissions.", "per_user"},
		{"resource_changed", "RECONNECT_REQUIRED", "This connector now points to a different server.", "per_user"},
		{"max_lifetime_exceeded", "MAX_LIFETIME_EXCEEDED", "This connection reached its time limit.", "per_user"},
		{"person@example.com token-value", "RECONNECT_REQUIRED", "", "per_user"},
		{"", "RECONNECT_REQUIRED", "", "per_user"},
		{"refresh_unavailable", "RECONNECT_REQUIRED", "The shared account's access expired", "shared"},
		{"refresh_rejected", "RECONNECT_REQUIRED", "The shared account's access", "shared"},
		{"scope_migration_required", "RECONNECT_REQUIRED", "different permissions", "shared"},
		{"resource_changed", "RECONNECT_REQUIRED", "different server", "shared"},
		{"max_lifetime_exceeded", "MAX_LIFETIME_EXCEEDED", "time limit", "shared"},
		{"person@example.com token-value", "RECONNECT_REQUIRED", "", "shared"},
		{"", "RECONNECT_REQUIRED", "", "shared"},
	} {
		t.Run(tc.model+"/"+tc.hint, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(v2SharedCredentialReleaseBundle(t, now, "users/me"), &doc); err != nil {
				t.Fatal(err)
			}
			doc["subject"] = map[string]any{"user_id": "user-alice", "groups": []string{"mail"}}
			doc["identities"] = []any{map[string]any{"source": "discord", "external_id": "discord-user-1", "user_id": "user-alice", "status": "linked", "groups": []string{"mail"}, "subject_token": "owner-subject-token", "expire_time": now.Add(time.Hour).Format(time.RFC3339Nano)}}
			set := doc["policy_set"].(map[string]any)
			connector := set["connectors"].([]any)[0].(map[string]any)
			connector["provider"], connector["kind"], connector["account_model"] = "gmail", "native", tc.model
			connector["capabilities"] = []any{map[string]any{"name": "gmail.messages.list", "mutating": false}}
			set["tool_policies"].([]any)[0].(map[string]any)["selector"] = map[string]any{"source_principal": "group:mail", "tool": "github.read_repo", "connector_id": "conn-fixture-0001"}
			bundle, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			bundle = []byte(strings.ReplaceAll(strings.ReplaceAll(string(bundle), "conn-fixture-0001", connectorID), "ws-fixture-0001", workspaceID))
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				failure := map[string]string{"provider": "gmail", "reason": tc.failure, "reconnect_hint": tc.hint}
				if r.URL.Path == credrelease.ResolvePath {
					_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{failure}})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{"failure": failure})
				}
			}))
			defer srv.Close()
			var audit strings.Builder
			cfg := testPolicyConfig{policyStateDir: t.TempDir(), token: "runtime-token"}
			local := NewLocalPDP(cfg, func(e json.RawMessage) { audit.Write(e) })
			defer local.Close()
			local.SetTokenlessOwnerSession(true)
			local.SetCredentialStore(credrelease.NewStore(credrelease.NewClient(srv.URL, "runtime-token", time.Second)))
			identity := &Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr(workspaceID), AgentID: "agent-fixture-0001"}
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
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/credentials:release", strings.NewReader(strings.ReplaceAll(`{"schema":"kei.credential-release-request/v1","tool":"github.read_repo","connector":{"connector_id":"conn-fixture-0001","capability":"gmail.messages.list"},"resource":"users/me"}`, "conn-fixture-0001", connectorID))))
			var got socketCredentialReleaseResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			expectedCode := "credential_reconnect_required"
			if tc.failure == "MAX_LIFETIME_EXCEEDED" {
				expectedCode = "credential_max_lifetime_exceeded"
			}
			if got.Decision != "deny" || got.ReasonCode != expectedCode {
				t.Fatalf("decision/code = %s/%s", got.Decision, got.ReasonCode)
			}
			if tc.contains == "" {
				if got.Reason != "the session credential could not be released" {
					t.Fatalf("reason = %q", got.Reason)
				}
			} else {
				command := "connect"
				if tc.model == "shared" {
					command = "reconnect"
					if !strings.Contains(got.Reason, "organization administrator") || strings.Contains(got.Reason, "Your access") || strings.Contains(got.Reason, "your access") {
						t.Fatalf("shared reason = %q", got.Reason)
					}
				}
				if !strings.Contains(got.Reason, tc.contains) || !strings.Contains(got.Reason, "kei connectors "+command+" "+connectorID+` --workspace "<workspace name>"`) {
					t.Fatalf("reason = %q", got.Reason)
				}
			}
			for _, forbidden := range []string{"person@example.com", "token-value", "owner-subject-token"} {
				if strings.Contains(got.Reason, forbidden) || strings.Contains(audit.String(), forbidden) {
					t.Fatal("sensitive value leaked")
				}
			}
		})
	}
}
