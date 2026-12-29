package daemonstatus

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

func TestRunTelemetryReportsRedactedStatus(t *testing.T) {
	dir := shortSocketTempDir(t)
	path := filepath.Join(dir, "runtime.sock")
	status := diagnostics.FirstPartyTelemetryStatus{
		Schema: diagnostics.FirstPartyTelemetryStatusSchema, StartedAt: time.Date(2026, 12, 18, 19, 0, 0, 0, time.UTC),
		State: "enabled", Eligibility: "enabled", LocalOptOut: false, CredentialConfigured: true,
		RelayConfigured: true, RecordsReceived: 3, LastRecordReceivedAt: timePtr(time.Date(2026, 12, 18, 19, 1, 0, 0, time.UTC)),
		Delivery: diagnostics.FirstPartyDeliveryStatus{RecordsQueued: 3, RecordsAccepted: 3, Attempts: 1, LastResult: "accepted", LastHTTPStatus: 200},
		RunSpans: diagnostics.PiRunSpanDeliveryStatus{Configured: true, EventsReceived: 2, StartsAccepted: 1, EndsPaired: 1, ExportAttempts: 1, ExportsAccepted: 1, LastResult: "accepted", LastHTTPStatus: 200},
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	startTelemetryTestServer(t, path, http.StatusOK, string(body))
	t.Setenv("KEI_RUNTIME_SOCKET_PATH", path)

	var stdout, stderr bytes.Buffer
	if code := RunTelemetry(nil, &stdout, &stderr); code != 0 {
		t.Fatalf("RunTelemetry exit=%d stderr=%q", code, stderr.String())
	}
	got := stdout.String()
	for _, expected := range []string{"telemetry: enabled", "eligibility: enabled", "records received: 3", "3 queued, 3 accepted", "last delivery result: accepted (HTTP 200)", "run spans configured: true", "2 received, 0 rejected; starts: 1 accepted, 1 paired ends, 0 pending", "1 attempted, 1 accepted, 0 failed", "last run span result: accepted (HTTP 200)"} {
		if !strings.Contains(got, expected) {
			t.Errorf("output missing %q: %s", expected, got)
		}
	}
	if strings.Contains(got, dir) || strings.Contains(got, "runtime.sock") {
		t.Fatalf("output leaked socket path: %s", got)
	}

	stdout.Reset()
	stderr.Reset()
	if code := RunTelemetry([]string{"--json"}, &stdout, &stderr); code != 0 {
		t.Fatalf("JSON RunTelemetry exit=%d stderr=%q", code, stderr.String())
	}
	var decoded diagnostics.FirstPartyTelemetryStatus
	if err := json.Unmarshal(stdout.Bytes(), &decoded); err != nil {
		t.Fatalf("invalid JSON output %q: %v", stdout.String(), err)
	}
	if decoded.RecordsReceived != 3 || decoded.Delivery.RecordsAccepted != 3 || decoded.RunSpans.EventsReceived != 2 || decoded.RunSpans.ExportsAccepted != 1 {
		t.Fatalf("JSON status = %+v", decoded)
	}
}

func TestRunTelemetryDoesNotLeakEndpointBodyAndRejectsUnknownFlags(t *testing.T) {
	dir := shortSocketTempDir(t)
	path := filepath.Join(dir, "runtime.sock")
	startTelemetryTestServer(t, path, http.StatusServiceUnavailable, "secret-response-canary")
	t.Setenv("KEI_RUNTIME_SOCKET_PATH", path)
	var stdout, stderr bytes.Buffer
	if code := RunTelemetry(nil, &stdout, &stderr); code == 0 {
		t.Fatal("unavailable endpoint returned success")
	}
	if strings.Contains(stdout.String()+stderr.String(), "secret-response-canary") {
		t.Fatalf("endpoint body leaked: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := RunTelemetry([]string{"--bad"}, &stdout, &stderr); code != 2 {
		t.Fatalf("unknown flag exit=%d stderr=%q", code, stderr.String())
	}
}

func startTelemetryTestServer(t *testing.T, path string, endpointStatus int, endpointBody string) {
	t.Helper()
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		listener.Close()
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/readyz":
			w.Header().Set("X-Kei-Proxy-Version", "v-test")
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == diagnostics.FirstPartyTelemetryStatusPath:
			w.WriteHeader(endpointStatus)
			_, _ = fmt.Fprintln(w, endpointBody)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
}

func timePtr(value time.Time) *time.Time { return &value }
