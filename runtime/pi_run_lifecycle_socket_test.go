package runtime

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type piRunRecorder struct{ events []diagnostics.PiRunEvent }

func (r *piRunRecorder) RecordPiRunLifecycle(e diagnostics.PiRunEvent) bool {
	r.events = append(r.events, e)
	return true
}

func (r *piRunRecorder) ResolveActivePiRun(traceSessionID, agentRunID string) (diagnostics.TraceRef, bool) {
	for i := len(r.events) - 1; i >= 0; i-- {
		event := r.events[i]
		if event.TraceSessionID != traceSessionID || event.AgentRunID != agentRunID {
			continue
		}
		if event.Event != "start" {
			return diagnostics.TraceRef{}, false
		}
		return diagnostics.TraceRef{SessionID: traceSessionID, AgentRunID: agentRunID}, true
	}
	return diagnostics.TraceRef{}, false
}

const piRunBody = `{"schema":"kei.first-party-run-lifecycle/v1","harness":"pi","event":"start","trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","observed_at":"2026-12-17T12:00:00Z"}`

func TestPiRunLifecycleSocketRouteTokenlessAndEligibilityGated(t *testing.T) {
	r := &piRunRecorder{}
	l := &LocalPDP{ownerUnavailable: true}
	l.SetPiRunLifecycleRecorder(r)
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	response := httptest.NewRecorder()
	h.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.PiRunLifecyclePath, piRunBody))
	if response.Code != http.StatusNoContent || len(r.events) != 1 {
		t.Fatalf("socket status=%d events=%d", response.Code, len(r.events))
	}
	outcomes := &recordingFirstPartyDiagnostics{}
	l.SetFirstPartyDiagnosticsRecorder(outcomes)
	outcomeBody := `{"schema":"kei.first-party-tool-outcome/v1","harness":"pi","tool_name":"read","outcome":"success","trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"}`
	response = httptest.NewRecorder()
	h.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, outcomeBody))
	if response.Code != http.StatusNoContent || len(outcomes.traces) != 1 || outcomes.traces[0].SessionID != "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e" {
		t.Fatalf("active Pi run reference was not resolved: status=%d traces=%+v", response.Code, outcomes.traces)
	}
	mismatched := strings.Replace(outcomeBody, "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", "0193f6a2-7c2e-7b3a-9d2e-4f8a1c2b3d4e", 1)
	response = httptest.NewRecorder()
	h.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, mismatched))
	if response.Code != http.StatusNoContent || len(outcomes.traces) != 2 || outcomes.traces[1] != (diagnostics.TraceRef{}) {
		t.Fatalf("mismatched Pi run reference was attached: status=%d traces=%+v", response.Code, outcomes.traces)
	}
	public := l.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	response = httptest.NewRecorder()
	public.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.PiRunLifecyclePath, piRunBody))
	if response.Code != http.StatusNotFound || len(r.events) != 1 {
		t.Fatalf("TCP route exposed: status=%d events=%d", response.Code, len(r.events))
	}
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: false, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	response = httptest.NewRecorder()
	h.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.PiRunLifecyclePath, piRunBody))
	if response.Code != http.StatusNoContent || len(r.events) != 1 {
		t.Fatalf("ineligible event recorded: status=%d events=%d", response.Code, len(r.events))
	}
}

func TestPiRunLifecycleSocketRejectsUnknownAndExtraContent(t *testing.T) {
	r := &piRunRecorder{}
	l := &LocalPDP{}
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	l.SetPiRunLifecycleRecorder(r)
	cases := []string{strings.TrimSuffix(piRunBody, "}") + `,"prompt":"private"}`, piRunBody + ` {}`, strings.Repeat("x", 513)}
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	for _, body := range cases {
		response := httptest.NewRecorder()
		h.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.PiRunLifecyclePath, body))
		if response.Code != http.StatusBadRequest {
			t.Errorf("accepted invalid body status=%d", response.Code)
		}
	}
	if len(r.events) != 0 {
		t.Fatal("invalid payload reached recorder")
	}
}
