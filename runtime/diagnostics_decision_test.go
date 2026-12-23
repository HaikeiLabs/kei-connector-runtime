package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-contracts/authorizerequest"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// An authorize call ships exactly one first-party decision record: the
// projection mirrors the decision the daemon reached, the harness comes from
// the caller metadata, and the tool name travels with it.
func TestFirstPartyPolicyDecisionRecordOnAuthorize(t *testing.T) {
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{Sessions: pdp.NewSessions(), ownerUnavailable: true}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyDecisionRecorder(recorder)
	id, err := local.Sessions.Create(pdp.Subject{UserID: "u-decision", Status: "linked"})
	if err != nil {
		t.Fatal(err)
	}
	body := `{"schema":"kei.authorize-request/v1","tool":"web_search","caller":{"harness":"codex","origin":"automation","session_ref":"chat-1"}}`
	// The socket surface is the owner's: the test handler allows the request
	// through unauthenticated the same way a live owner socket is trusted.
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kei-Session", id)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("authorize = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Decision   string `json:"decision"`
		ReasonCode string `json:"reason_code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(recorder.decisions) != 1 {
		t.Fatalf("sent %d decision records for one authorize call", len(recorder.decisions))
	}
	got := recorder.decisions[0]
	want := "deny"
	if out.Decision == "allow" {
		want = "permit"
	}
	if got.Decision != want {
		t.Errorf("decision = %q, want %q (response decision %q)", got.Decision, want, out.Decision)
	}
	if got.Harness != diagnostics.HarnessCodex {
		t.Errorf("harness = %q, want codex (caller harness)", got.Harness)
	}
	if got.ToolName != "web_search" {
		t.Errorf("tool name = %q, want web_search", got.ToolName)
	}
	if got.ReasonCode != out.ReasonCode {
		t.Errorf("reason code = %q, want %q", got.ReasonCode, out.ReasonCode)
	}
	if len(recorder.checkErrors) != 0 {
		t.Errorf("a completed decision must not ship a check error: %+v", recorder.checkErrors)
	}
}

// An authorize call with no first-party harness metadata — no caller harness
// and no framework — ships no decision record. Caller harness wins over the
// MCP framework field.
func TestFirstPartyPolicyDecisionRecordHarnessResolution(t *testing.T) {
	cases := []struct {
		name      string
		caller    *authorizerequest.Caller
		framework string
		want      diagnostics.Harness
	}{
		{name: "caller harness wins", caller: &authorizerequest.Caller{Harness: strPtr("pi")}, framework: "codex", want: diagnostics.HarnessPi},
		{name: "framework fallback", framework: "opencode", want: diagnostics.HarnessOpenCode},
		{name: "unknown harness", caller: &authorizerequest.Caller{Harness: strPtr("openwebui")}, framework: "openwebui", want: ""},
		{name: "no metadata", want: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recorder := &recordingFirstPartyDiagnostics{}
			local := &LocalPDP{Sessions: pdp.NewSessions()}
			local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
			local.SetFirstPartyDecisionRecorder(recorder)
			req := socketAuthorizeRequest{Tool: "web_search", Framework: tc.framework, Caller: tc.caller}
			local.recordFirstPartyPolicyDecision(req, pdp.Decision{Allow: true}, false)
			if tc.want == "" {
				if len(recorder.decisions) != 0 {
					t.Fatalf("shipped %d decision records without first-party harness metadata", len(recorder.decisions))
				}
				return
			}
			if len(recorder.decisions) != 1 || recorder.decisions[0].Harness != tc.want {
				t.Fatalf("decision records = %+v, want harness %q", recorder.decisions, tc.want)
			}
			if got := recorder.decisions[0].Decision; got != "permit" {
				t.Errorf("allow decision mapped to %q, want permit", got)
			}
		})
	}
}

// Connector-class decisions audit as connector:<id>/<capability>; the slash is
// outside the bounded tool-name shape, so the record ships without
// kei.tool.name instead of with an unsendable value.
func TestFirstPartyPolicyDecisionRecordConnectorToolOmitted(t *testing.T) {
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyDecisionRecorder(recorder)
	req := socketAuthorizeRequest{
		Connector: &socketAuthorizeConnector{ConnectorID: "conn-1", Capability: "database.query"},
		Framework: "pi",
	}
	local.recordFirstPartyPolicyDecision(req, pdp.Decision{Allow: true}, false)
	if len(recorder.decisions) != 1 {
		t.Fatalf("sent %d decision records", len(recorder.decisions))
	}
	if got := recorder.decisions[0].ToolName; got != "" {
		t.Errorf("tool name = %q, want empty", got)
	}
}

// A policy check that cannot complete ships the bounded check-error record:
// authorization_runtime category, local_policy_check_failed code, error
// outcome — and no policy.decision. Without harness metadata nothing ships.
func TestFirstPartyPolicyCheckErrorRecordOnAuthorize(t *testing.T) {
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{Sessions: pdp.NewSessions()}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyDecisionRecorder(recorder)
	caller := &authorizerequest.Caller{Harness: strPtr("codex"), Origin: strPtr("interactive"), SessionRef: strPtr("s-1")}
	local.recordFirstPartyPolicyCheckError(socketAuthorizeRequest{Tool: "shell", Caller: caller})
	if len(recorder.checkErrors) != 1 {
		t.Fatalf("sent %d check-error records", len(recorder.checkErrors))
	}
	got := recorder.checkErrors[0]
	if got.Harness != diagnostics.HarnessCodex || got.ToolName != "shell" {
		t.Fatalf("check error = %+v", got)
	}
	local.recordFirstPartyPolicyCheckError(socketAuthorizeRequest{Tool: "shell"})
	if len(recorder.checkErrors) != 1 {
		t.Fatalf("shipped a check error without harness metadata: %+v", recorder.checkErrors)
	}
}
