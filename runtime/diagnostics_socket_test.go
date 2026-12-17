package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type recordingFirstPartyDiagnostics struct {
	events []diagnostics.ToolOutcome
}

func firstPartyDiagnosticRequest(target, body string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	return request
}

func (r *recordingFirstPartyDiagnostics) RecordToolOutcomeLog(event diagnostics.ToolOutcome) bool {
	r.events = append(r.events, event)
	return true
}

func TestFirstPartyToolOutcomeIsTokenlessSocketOnlyAndAuditIndependent(t *testing.T) {
	auditCalls := 0
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{emit: func(json.RawMessage) { auditCalls++ }, ownerUnavailable: true}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyDiagnosticsRecorder(recorder)
	request := diagnostics.FirstPartyToolOutcomeRequest{Schema: diagnostics.FirstPartyToolOutcomeSchema, Harness: diagnostics.HarnessCodex, ToolName: "shell", Outcome: diagnostics.OutcomeSuccess}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}

	socketHandler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	response := httptest.NewRecorder()
	socketHandler.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, string(body)))
	if response.Code != http.StatusNoContent || len(recorder.events) != 1 {
		t.Fatalf("tokenless socket submission status=%d events=%+v body=%q", response.Code, recorder.events, response.Body.String())
	}
	if got := recorder.events[0]; got.Harness != diagnostics.HarnessCodex || got.ToolName != "shell" || got.Outcome != diagnostics.OutcomeSuccess || auditCalls != 0 {
		t.Fatalf("unexpected event or audit side effect: event=%+v audit_calls=%d", got, auditCalls)
	}

	public := local.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	response = httptest.NewRecorder()
	public.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, string(body)))
	if response.Code != http.StatusNotFound || len(recorder.events) != 1 {
		t.Fatalf("TCP handler exposed diagnostics route: status=%d events=%d", response.Code, len(recorder.events))
	}
}

func TestFirstPartyToolOutcomeRequiresFreshEnabledPolicy(t *testing.T) {
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{}
	local.SetFirstPartyDiagnosticsRecorder(recorder)
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	body := `{"schema":"kei.first-party-tool-outcome/v1","harness":"codex","tool_name":"shell","outcome":"success"}`
	cases := []struct {
		name     string
		identity *Identity
	}{
		{name: "missing cache"},
		{name: "missing timestamp", identity: &Identity{FirstPartyDiagnosticsEnabled: true}},
		{name: "expired cache", identity: &Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().Add(-firstPartyDiagnosticsPolicyMaxAge - time.Second)}},
		{name: "admin opt out", identity: &Identity{FirstPartyDiagnosticsEnabled: false, DiagnosticsPolicyFetchedAt: time.Now().UTC()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			local.identity.Store(tc.identity)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, body))
			if response.Code != http.StatusNoContent || len(recorder.events) != 0 {
				t.Fatalf("ineligible submission was not dropped: status=%d events=%d", response.Code, len(recorder.events))
			}
		})
	}
}

func TestFirstPartyToolOutcomeRejectsMalformedOrExtendedPayloads(t *testing.T) {
	recorder := &recordingFirstPartyDiagnostics{}
	local := &LocalPDP{}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyDiagnosticsRecorder(recorder)
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	valid := `{"schema":"kei.first-party-tool-outcome/v1","harness":"codex","tool_name":"shell","outcome":"success"}`
	cases := []struct {
		name, target, contentType, body string
	}{
		{name: "unknown field", target: diagnostics.FirstPartyToolOutcomePath, contentType: "application/json", body: strings.TrimSuffix(valid, "}") + `,"args":"private"}`},
		{name: "wrong schema", target: diagnostics.FirstPartyToolOutcomePath, contentType: "application/json", body: strings.Replace(valid, diagnostics.FirstPartyToolOutcomeSchema, "other", 1)},
		{name: "query", target: diagnostics.FirstPartyToolOutcomePath + "?debug=true", contentType: "application/json", body: valid},
		{name: "content type", target: diagnostics.FirstPartyToolOutcomePath, contentType: "text/plain", body: valid},
		{name: "invalid harness outcome", target: diagnostics.FirstPartyToolOutcomePath, contentType: "application/json", body: strings.Replace(valid, `"outcome":"success"`, `"outcome":"error"`, 1)},
		{name: "oversized", target: diagnostics.FirstPartyToolOutcomePath, contentType: "application/json", body: strings.Repeat("x", 513)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, tc.target, strings.NewReader(tc.body))
			request.Header.Set("Content-Type", tc.contentType)
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%q", response.Code, response.Body.String())
			}
		})
	}
	if len(recorder.events) != 0 {
		t.Fatalf("invalid requests reached exporter: %+v", recorder.events)
	}
}
