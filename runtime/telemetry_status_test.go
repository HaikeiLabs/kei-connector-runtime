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

func TestTelemetryStatusIsSocketOnlyAndTracksValidReceipts(t *testing.T) {
	local := &LocalPDP{}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	local.SetFirstPartyTelemetryConfig(false, true)
	local.SetFirstPartyDiagnosticsRecorder(&recordingFirstPartyDiagnostics{})
	local.SetPiRunLifecycleRecorder(diagnostics.NewPiRunSpanExporter(func() bool { return true }, "", "fake-token"))
	socketHandler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })

	status := readTelemetryStatus(t, socketHandler)
	if status.State != "enabled" || status.Eligibility != "enabled" || !status.RelayConfigured || status.RecordsReceived != 0 || !status.RunSpans.Configured || status.RunSpans.LastResult != "none" {
		t.Fatalf("initial status = %+v", status)
	}

	body := `{"schema":"kei.first-party-tool-outcome/v1","harness":"pi","tool_name":"bash","outcome":"success"}`
	response := httptest.NewRecorder()
	socketHandler.ServeHTTP(response, firstPartyDiagnosticRequest(diagnostics.FirstPartyToolOutcomePath, body))
	if response.Code != http.StatusNoContent {
		t.Fatalf("event status=%d body=%q", response.Code, response.Body.String())
	}
	status = readTelemetryStatus(t, socketHandler)
	if status.RecordsReceived != 1 || status.LastRecordReceivedAt == nil {
		t.Fatalf("receipt missing from status: %+v", status)
	}
	runResponse := httptest.NewRecorder()
	socketHandler.ServeHTTP(runResponse, firstPartyDiagnosticRequest(diagnostics.PiRunLifecyclePath, piRunBody))
	if runResponse.Code != http.StatusNoContent {
		t.Fatalf("run lifecycle status=%d body=%q", runResponse.Code, runResponse.Body.String())
	}
	status = readTelemetryStatus(t, socketHandler)
	if status.RunSpans.EventsReceived != 1 || status.RunSpans.StartsAccepted != 1 || status.RunSpans.PendingStarts != 1 || status.RunSpans.EventsRejected != 0 {
		t.Fatalf("run span status missing lifecycle counts: %+v", status.RunSpans)
	}
	if strings.Contains(response.Body.String(), "bash") {
		t.Fatalf("status route leaked event data: %q", response.Body.String())
	}

	publicHandler := local.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	response = httptest.NewRecorder()
	publicHandler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, diagnostics.FirstPartyTelemetryStatusPath, nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("telemetry status leaked to TCP handler: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestTelemetryStatusExplainsFailClosedEligibilityAndLocalVeto(t *testing.T) {
	local := &LocalPDP{}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().Add(-firstPartyDiagnosticsPolicyMaxAge - time.Second)})
	local.SetFirstPartyTelemetryConfig(false, true)
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	status := readTelemetryStatus(t, handler)
	if status.State != "stale" || status.Eligibility != "stale" {
		t.Fatalf("stale eligibility status = %+v", status)
	}

	local.SetFirstPartyTelemetryConfig(true, true)
	status = readTelemetryStatus(t, handler)
	if status.State != "disabled_local_opt_out" || !status.LocalOptOut {
		t.Fatalf("local veto status = %+v", status)
	}
}

func readTelemetryStatus(t *testing.T, handler http.Handler) diagnostics.FirstPartyTelemetryStatus {
	t.Helper()
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, diagnostics.FirstPartyTelemetryStatusPath, nil))
	if response.Code != http.StatusOK {
		t.Fatalf("telemetry status=%d body=%q", response.Code, response.Body.String())
	}
	var status diagnostics.FirstPartyTelemetryStatus
	if err := json.Unmarshal(response.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if status.Schema != diagnostics.FirstPartyTelemetryStatusSchema {
		t.Fatalf("schema=%q", status.Schema)
	}
	return status
}
