package diagnostics

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	collecttrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const testPiSession = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
const testPiRun = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70"

func piEvent(kind, at string) PiRunEvent {
	return PiRunEvent{Schema: PiRunLifecycleSchema, Harness: "pi", Event: kind, TraceSessionID: testPiSession, AgentRunID: testPiRun, ObservedAt: at}
}

func TestPiRunLifecycleStrictSchema(t *testing.T) {
	base := `{"schema":"kei.first-party-run-lifecycle/v1","harness":"pi","event":"start","trace_session_id":"` + testPiSession + `","agent_run_id":"` + testPiRun + `","observed_at":"2026-12-17T12:00:00Z"}`
	cases := []string{base, strings.TrimSuffix(base, "}") + `,"args":"secret"}`, strings.TrimSuffix(base, "}") + ` } garbage`, strings.Replace(base, `"event":"start"`, `"event":"start","event":"end"`, 1)}
	for i, body := range cases {
		_, ok := DecodePiRunEvent([]byte(body))
		if ok != (i == 0) {
			t.Errorf("case %d accepted=%v", i, ok)
		}
	}
	if _, ok := DecodePiRunEvent([]byte(strings.Repeat("x", piRunLifecycleMaxBytes+1))); ok {
		t.Fatal("oversized payload accepted")
	}
}

func TestPiRunLifecyclePairingDedupeAndExport(t *testing.T) {
	var payload string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/traces" || r.Header.Get("Authorization") != "Bearer daemon-secret" {
			t.Errorf("unexpected route/auth: %s %q", r.URL.Path, r.Header.Get("Authorization"))
		}
		b, _ := io.ReadAll(r.Body)
		payload = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "daemon-secret")
	e.endpoint = server.URL + "/v1/traces"
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("start rejected")
	}
	if e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:01Z")) {
		t.Fatal("duplicate start accepted")
	}
	if !e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:03Z")) {
		t.Fatal("matching end rejected")
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:04Z")) {
		t.Fatal("duplicate end accepted")
	}
	if !strings.Contains(payload, `"name":"agent.run"`) || !strings.Contains(payload, `"name":"kei-connector-runtime/traces"`) || !strings.Contains(payload, `"key":"kei.trace_session.id"`) || !strings.Contains(payload, `"key":"kei.agent_run.id"`) || strings.Contains(payload, "daemon-secret") || strings.Contains(payload, "operation.outcome") {
		t.Fatalf("unsafe/invalid span payload: %s", payload)
	}
	var exported collecttrace.ExportTraceServiceRequest
	if err := protojson.Unmarshal([]byte(payload), &exported); err != nil {
		t.Fatal(err)
	}
	span := exported.ResourceSpans[0].ScopeSpans[0].Spans[0]
	start, _ := time.Parse(time.RFC3339Nano, "2026-12-17T12:00:00Z")
	end, _ := time.Parse(time.RFC3339Nano, "2026-12-17T12:00:03Z")
	if span.StartTimeUnixNano != uint64(start.UnixNano()) || span.EndTimeUnixNano != uint64(end.UnixNano()) {
		t.Fatalf("span timestamps = %d..%d, want %d..%d", span.StartTimeUnixNano, span.EndTimeUnixNano, start.UnixNano(), end.UnixNano())
	}
	if allZero(span.TraceId) || allZero(span.SpanId) {
		t.Fatal("OTel trace/span ID is zero")
	}
	keisession, _ := hex.DecodeString(strings.ReplaceAll(testPiSession, "-", ""))
	keirun, _ := hex.DecodeString(strings.ReplaceAll(testPiRun, "-", ""))
	if bytes.Equal(span.TraceId, keisession) || bytes.Equal(span.SpanId, keirun[:8]) || bytes.Equal(span.SpanId, keirun[8:]) {
		t.Fatal("OTel IDs reused Kei IDs")
	}
}

func allZero(id []byte) bool {
	for _, b := range id {
		if b != 0 {
			return false
		}
	}
	return true
}

func TestPiRunSpanExporterConstructorDisablement(t *testing.T) {
	if NewPiRunSpanExporter(nil, "", "token") != nil {
		t.Fatal("nil eligibility enabled exporter")
	}
	if NewPiRunSpanExporter(func() bool { return true }, "true", "token") != nil {
		t.Fatal("local opt-out did not disable exporter")
	}
	if NewPiRunSpanExporter(func() bool { return true }, "", "") != nil {
		t.Fatal("missing token enabled exporter")
	}
	if NewPiRunSpanExporter(func() bool { return true }, "", "bad\ntoken") != nil {
		t.Fatal("multiline token enabled exporter")
	}
}

func TestPiRunLifecycleRejectsReversedCrossScopeAndIneligible(t *testing.T) {
	e := NewPiRunSpanExporter(func() bool { return false }, "", "token")
	if e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("ineligible start accepted")
	}
	e.eligible = func() bool { return true }
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:00Z")) {
		t.Fatal("unpaired end accepted")
	}
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("start rejected")
	}
	other := piEvent("end", "2026-12-17T12:00:01Z")
	other.TraceSessionID = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4f"
	if e.RecordPiRunLifecycle(other) {
		t.Fatal("cross-scope end accepted")
	}
}

func TestPiRunLifecycleExpiresUnmatchedStartsWithoutSyntheticEnds(t *testing.T) {
	e := NewPiRunSpanExporter(func() bool { return true }, "", "token")
	for i := 0; i < piRunPairLimit; i++ {
		run := testPiRun[:len(testPiRun)-4] + fmt.Sprintf("%04x", i)
		ev := PiRunEvent{Schema: PiRunLifecycleSchema, Harness: "pi", Event: "start", TraceSessionID: testPiSession, AgentRunID: run, ObservedAt: "2026-12-17T12:00:00Z"}
		if !e.RecordPiRunLifecycle(ev) {
			t.Fatalf("start %d rejected", i)
		}
	}
	for key, pair := range e.pairs {
		pair.receivedAt = pair.receivedAt.Add(-2 * piRunPairTTL)
		e.pairs[key] = pair
	}
	fresh := piEvent("start", "2026-12-17T12:00:00Z")
	fresh.AgentRunID = "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"
	if !e.RecordPiRunLifecycle(fresh) {
		t.Fatal("expired unmatched starts did not free capacity")
	}
	if len(e.pairs) != 1 || len(e.seen) != 0 {
		t.Fatalf("expired starts left state or created ends: pairs=%d seen=%d", len(e.pairs), len(e.seen))
	}
}

func TestPiRunLifecycleTransportFailureIsIsolated(t *testing.T) {
	e := NewPiRunSpanExporter(func() bool { return true }, "", "token")
	e.endpoint = "http://127.0.0.1:1/v1/traces"
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("start rejected")
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:01Z")) {
		t.Fatal("failed export reported success")
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:02Z")) {
		t.Fatal("duplicate end retried")
	}
}
