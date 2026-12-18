package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// nativeOAuthBridge answers as the identity service does for a built-in
// provider: a user's connection is stored under the provider's name, so the
// per-connector method does not find it.
type nativeOAuthBridge struct {
	mu        sync.Mutex
	provider  string
	failure   string
	expires   []time.Time // of each answer; the last one repeats
	answers   int
	connector int
}

func (b *nativeOAuthBridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if r.URL.Path != credrelease.ResolvePath {
		b.connector++
		_ = json.NewEncoder(w).Encode(map[string]any{"connector_id": "conn-fixture-0001", "failure": map[string]any{"reason": "NOT_CONNECTED"}})
		return
	}
	if r.Header.Get("X-Kei-Subject-Token") != "owner-subject-token" {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	if b.failure != "" {
		_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{map[string]any{"provider": b.provider, "reason": b.failure}}})
		return
	}
	i := min(b.answers, len(b.expires)-1)
	b.answers++
	_ = json.NewEncoder(w).Encode(map[string]any{"credentials": []any{map[string]any{
		"provider": b.provider, "access_token": "gmail-token-" + string(rune('1'+i)), "token_type": "Bearer",
		"expire_time": b.expires[i].UTC().Format(time.RFC3339),
	}}})
}

// The installation owner reads Gmail with one group permit naming the tool and
// the connector.
func TestTokenlessOwnerReleasesANativePerUserCredential(t *testing.T) {
	policybundle.SetV2SchemaValidator(runtimeV2SchemaValidator(t))
	const request = `"tool":"github.read_repo","connector":{"connector_id":"conn-fixture-0001","capability":"gmail.messages.list"},"resource":"users/me"}`
	now := time.Now().UTC()
	valid, past := now.Add(time.Hour), now.Add(-time.Minute)
	for _, tc := range []struct {
		name             string
		accountModel     string
		permitConnector  string
		noIdentity       bool
		bridgeProvider   string
		failure          string
		reasonContains   []string
		reasonOmit       string
		expires          []time.Time
		decision, reason string
		token            string
	}{
		{name: "held token", expires: []time.Time{valid}, decision: "allow", token: "gmail-token-1"},
		{name: "expired token is renewed", expires: []time.Time{past, valid}, decision: "allow", token: "gmail-token-2"},
		{name: "expired token that is not renewed", expires: []time.Time{past}, decision: "deny", reason: "credential_provider_unavailable"},
		{name: "unknown failure", failure: "NEW_FAILURE", expires: []time.Time{valid}, decision: "deny", reason: "credential_release_failed", reasonContains: []string{"NEW_FAILURE"}},
		{name: "untrusted failure text", failure: "secret response body", expires: []time.Time{valid}, decision: "deny", reason: "credential_release_failed", reasonOmit: "secret response body"},
		{name: "not connected", failure: "NOT_CONNECTED", expires: []time.Time{valid}, decision: "deny", reason: "credential_not_connected"},
		{name: "another provider's token", bridgeProvider: "google_drive", expires: []time.Time{valid}, decision: "deny", reason: "credential_not_connected"},
		{name: "permit without the connector", permitConnector: "-", expires: []time.Time{valid}, decision: "deny", reason: "connector_not_named"},
		{name: "permit for another connector", permitConnector: "conn-other", expires: []time.Time{valid}, decision: "deny", reason: "no_matching_policy"},
		{name: "owner without a linked identity", noIdentity: true, expires: []time.Time{valid}, decision: "deny", reason: "no_session", reasonContains: []string{"owner connections", "linked", "kei bot connections enable"}},
		{name: "shared connector never gets the user's token", accountModel: "shared", expires: []time.Time{valid}, decision: "deny", reason: "credential_not_connected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]any
			if err := json.Unmarshal(v2SharedCredentialReleaseBundle(t, now, "users/me"), &doc); err != nil {
				t.Fatal(err)
			}
			doc["subject"] = map[string]any{"user_id": "user-alice", "groups": []string{"mail"}}
			doc["identities"] = []any{}
			if !tc.noIdentity {
				doc["identities"] = []any{map[string]any{
					"source": "discord", "external_id": "discord-user-1", "user_id": "user-alice", "status": "linked", "groups": []string{"mail"},
					"subject_token": "owner-subject-token", "expire_time": now.Add(time.Hour).Format(time.RFC3339Nano),
				}}
			}
			set := doc["policy_set"].(map[string]any)
			connector := set["connectors"].([]any)[0].(map[string]any)
			connector["provider"], connector["kind"], connector["account_model"] = "gmail", "native", "per_user"
			if tc.accountModel != "" {
				connector["account_model"] = tc.accountModel
			}
			connector["capabilities"] = []any{map[string]any{"name": "gmail.messages.list", "mutating": false}}
			selector := map[string]any{"source_principal": "group:mail", "tool": "github.read_repo", "connector_id": "conn-fixture-0001"}
			switch tc.permitConnector {
			case "":
			case "-":
				delete(selector, "connector_id")
			default:
				selector["connector_id"] = tc.permitConnector
			}
			set["tool_policies"].([]any)[0].(map[string]any)["selector"] = selector
			bundle, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}

			bridge := &nativeOAuthBridge{provider: "gmail", expires: tc.expires, failure: tc.failure}
			if tc.bridgeProvider != "" {
				bridge.provider = tc.bridgeProvider
			}
			srv := httptest.NewServer(bridge)
			defer srv.Close()
			var audit strings.Builder
			cfg := testPolicyConfig{policyStateDir: t.TempDir(), token: "runtime-token"}
			local := NewLocalPDP(cfg, func(event json.RawMessage) { audit.Write(event) })
			defer local.Close()
			local.SetTokenlessOwnerSession(true)
			local.SetCredentialStore(credrelease.NewStore(credrelease.NewClient(srv.URL, "runtime-token", time.Second)))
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

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/credentials:release", strings.NewReader(`{"schema":"kei.credential-release-request/v1",`+request)))
			var got socketCredentialReleaseResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("status %d, body %s", rec.Code, rec.Body)
			}
			if got.Decision != tc.decision || got.ReasonCode != tc.reason {
				t.Fatalf("release = %s/%s, want %s/%s", got.Decision, got.ReasonCode, tc.decision, tc.reason)
			}
			for _, want := range tc.reasonContains {
				if !strings.Contains(got.Reason, want) || !strings.Contains(audit.String(), want) {
					t.Errorf("reason = %q, audit = %s; want both to contain %q", got.Reason, audit.String(), want)
				}
			}
			if tc.reasonOmit != "" && (strings.Contains(got.Reason, tc.reasonOmit) || strings.Contains(audit.String(), tc.reasonOmit)) {
				t.Error("untrusted failure text leaked into the response or audit")
			}
			if strings.Contains(audit.String(), "gmail-token") {
				t.Error("the audit record carries the token")
			}
			if tc.decision == "deny" {
				if got.Credential != nil || strings.Contains(rec.Body.String(), "gmail-token") {
					t.Fatalf("a deny carries a credential: %s", rec.Body)
				}
				return
			}
			want := socketCredentialReleaseCred{ConnectorID: "conn-fixture-0001", AccountModel: "per_user", AccessToken: tc.token, ExpiresAt: valid.Format(time.RFC3339)}
			if got.Credential == nil || *got.Credential != want {
				t.Fatalf("credential = %+v, want %+v", got.Credential, want)
			}
			if bridge.connector != 0 {
				t.Errorf("the per-connector method was called %d times", bridge.connector)
			}
		})
	}
}
