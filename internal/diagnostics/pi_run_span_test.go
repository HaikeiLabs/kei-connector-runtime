package diagnostics

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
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

func TestProcessSpanIsRuntimeLinkedAndContentFree(t *testing.T) {
	var payload string
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		payload = string(b)
		w.WriteHeader(http.StatusOK)
	}))
	defer sink.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "local-test-token")
	e.endpoint = sink.URL + "/v1/traces"
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("parent start rejected")
	}
	parent, ok := e.ResolveProcessParent(testPiSession, testPiRun)
	if !ok {
		t.Fatal("parent unavailable")
	}
	child, ok := e.StartProcessSpan(parent, "codex")
	if !ok {
		t.Fatal("child start rejected")
	}
	if active, ok := e.ResolveProcessParent(child.TraceSessionID, child.AgentRunID); !ok || active.SpanID != child.SpanID {
		t.Fatal("runtime child run unavailable for nesting")
	}
	if !e.EndProcessSpan(child.AgentRunID, "nonzero") {
		t.Fatal("child end rejected")
	}
	if !strings.Contains(payload, `"name":"codex.process"`) || !strings.Contains(payload, `"kei.process.exit.class"`) || !strings.Contains(payload, `"nonzero"`) || !strings.Contains(payload, `"parentSpanId":"`+parent.SpanID+`"`) {
		t.Fatalf("missing safe process span fields: %s", payload)
	}
	for _, forbidden := range []string{"argv-canary", "env-canary", "output-canary", "prompt-canary", "raw-error"} {
		if strings.Contains(payload, forbidden) {
			t.Fatalf("sensitive marker exported: %s", forbidden)
		}
	}
	if e.EndProcessSpan(child.AgentRunID, "normal") {
		t.Fatal("replayed end accepted")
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
	ref, active := e.ResolveActivePiRun(testPiSession, testPiRun)
	if !active || ref.SessionID != testPiSession || ref.AgentRunID != testPiRun {
		t.Fatalf("active run reference = %+v, %v", ref, active)
	}
	if len(ref.TraceID) != 32 || len(ref.SpanID) != 16 {
		t.Fatalf("accepted lifecycle start did not retain runtime-minted IDs: %+v", ref)
	}
	parent, active := e.ResolveProcessParent(testPiSession, testPiRun)
	if !active || parent.TraceID != ref.TraceID || parent.SpanID != ref.SpanID {
		t.Fatalf("process parent reference = %+v, %v; want exact active span", parent, active)
	}
	if e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:01Z")) {
		t.Fatal("duplicate start accepted")
	}
	if !e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:03Z")) {
		t.Fatal("matching end rejected")
	}
	if _, active := e.ResolveActivePiRun(testPiSession, testPiRun); active {
		t.Fatal("ended run reference remained active")
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:04Z")) {
		t.Fatal("duplicate end accepted")
	}
	if !strings.Contains(payload, `"name":"agent.run"`) || !strings.Contains(payload, `"name":"kei-connector-runtime/traces"`) || !strings.Contains(payload, `"key":"kei.trace_session.id"`) || !strings.Contains(payload, `"key":"kei.agent_run.id"`) || strings.Contains(payload, "daemon-secret") || strings.Contains(payload, "operation.outcome") {
		t.Fatalf("unsafe/invalid span payload: %s", payload)
	}
	parsed, err := parseOTLPJSONContract([]byte(payload))
	if err != nil {
		t.Fatalf("HAI-1643 OTLP JSON parser contract rejected payload: %v", err)
	}
	start, _ := time.Parse(time.RFC3339Nano, "2026-12-17T12:00:00Z")
	end, _ := time.Parse(time.RFC3339Nano, "2026-12-17T12:00:03Z")
	if parsed.start != strconv.FormatInt(start.UnixNano(), 10) || parsed.end != strconv.FormatInt(end.UnixNano(), 10) {
		t.Fatalf("timestamps = %s..%s, want %d..%d", parsed.start, parsed.end, start.UnixNano(), end.UnixNano())
	}
	keisession := strings.ReplaceAll(testPiSession, "-", "")
	keirun := strings.ReplaceAll(testPiRun, "-", "")
	if parsed.traceID == keisession || parsed.spanID == keirun[:16] || parsed.spanID == keirun[16:] {
		t.Fatal("OTel IDs reused Kei IDs")
	}
	status := e.PiRunSpanStatus()
	if !status.Configured || status.EventsReceived != 4 || status.EventsRejected != 2 || status.StartsAccepted != 1 || status.EndsPaired != 1 || status.ExportAttempts != 1 || status.ExportsAccepted != 1 || status.ExportsFailed != 0 || status.PendingStarts != 0 || status.LastResult != "duplicate_event" || status.LastHTTPStatus != 0 {
		t.Fatalf("run span status = %+v", status)
	}
	if status.LastEventAt == nil || status.LastAttemptAt == nil || status.LastSuccessAt == nil {
		t.Fatalf("run span timestamps missing: %+v", status)
	}
}

type parsedOTLPSpan struct{ traceID, spanID, parentSpanID, start, end string }

// parseOTLPJSONContract mirrors the receiver's critical HAI-1643 wire checks:
// OTLP IDs are nonzero hexadecimal strings, and root spans omit parentSpanId.
func parseOTLPJSONContract(body []byte) (parsedOTLPSpan, error) {
	var doc struct {
		ResourceSpans []struct {
			ScopeSpans []struct {
				Spans []struct {
					TraceID      string  `json:"traceId"`
					SpanID       string  `json:"spanId"`
					ParentSpanID *string `json:"parentSpanId"`
					Start        string  `json:"startTimeUnixNano"`
					End          string  `json:"endTimeUnixNano"`
				} `json:"spans"`
			} `json:"scopeSpans"`
		} `json:"resourceSpans"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return parsedOTLPSpan{}, err
	}
	if len(doc.ResourceSpans) != 1 || len(doc.ResourceSpans[0].ScopeSpans) != 1 || len(doc.ResourceSpans[0].ScopeSpans[0].Spans) != 1 {
		return parsedOTLPSpan{}, fmt.Errorf("unexpected span cardinality")
	}
	span := doc.ResourceSpans[0].ScopeSpans[0].Spans[0]
	trace, err := hex.DecodeString(span.TraceID)
	if err != nil || len(span.TraceID) != 32 || strings.ToLower(span.TraceID) != span.TraceID || allZero(trace) {
		return parsedOTLPSpan{}, fmt.Errorf("invalid OTLP traceId")
	}
	id, err := hex.DecodeString(span.SpanID)
	if err != nil || len(span.SpanID) != 16 || strings.ToLower(span.SpanID) != span.SpanID || allZero(id) {
		return parsedOTLPSpan{}, fmt.Errorf("invalid OTLP spanId")
	}
	if span.ParentSpanID != nil {
		parent, err := hex.DecodeString(*span.ParentSpanID)
		if err != nil || len(*span.ParentSpanID) != 16 || strings.ToLower(*span.ParentSpanID) != *span.ParentSpanID || allZero(parent) {
			return parsedOTLPSpan{}, fmt.Errorf("invalid OTLP parentSpanId")
		}
	}
	if _, err := strconv.ParseUint(span.Start, 10, 64); err != nil {
		return parsedOTLPSpan{}, err
	}
	if _, err := strconv.ParseUint(span.End, 10, 64); err != nil {
		return parsedOTLPSpan{}, err
	}
	parentSpanID := ""
	if span.ParentSpanID != nil {
		parentSpanID = *span.ParentSpanID
	}
	return parsedOTLPSpan{traceID: span.TraceID, spanID: span.SpanID, parentSpanID: parentSpanID, start: span.Start, end: span.End}, nil
}

func TestPiRunSpanExporterLinksValidatedChildAndNestedGrandchild(t *testing.T) {
	var spans []parsedOTLPSpan
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		span, err := parseOTLPJSONContract(body)
		if err != nil {
			t.Errorf("invalid fake-receiver span: %v", err)
		}
		spans = append(spans, span)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "fake-local-token")
	e.endpoint = server.URL + "/v1/traces"
	start := func(run, at string, parent *ProcessParentRef) {
		event := PiRunEvent{Schema: PiRunLifecycleSchema, Harness: "pi", Event: "start", TraceSessionID: testPiSession, AgentRunID: run, ObservedAt: at, Parent: parent}
		if !e.RecordPiRunLifecycle(event) {
			t.Fatalf("start rejected for %s", run)
		}
	}
	end := func(run, at string) {
		event := PiRunEvent{Schema: PiRunLifecycleSchema, Harness: "pi", Event: "end", TraceSessionID: testPiSession, AgentRunID: run, ObservedAt: at}
		if !e.RecordPiRunLifecycle(event) {
			t.Fatalf("end rejected for %s", run)
		}
	}
	start(testPiRun, "2026-12-17T12:00:00Z", nil)
	root, ok := e.ResolveProcessParent(testPiSession, testPiRun)
	if !ok {
		t.Fatal("root parent ref unavailable")
	}
	childRun := "0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70"
	start(childRun, "2026-12-17T12:00:01Z", &root)
	child, ok := e.ResolveProcessParent(testPiSession, childRun)
	if !ok || child.TraceID != root.TraceID || child.SpanID == root.SpanID {
		t.Fatalf("child ref=%+v, root=%+v, active=%v", child, root, ok)
	}
	grandRun := "0193f6a2-7c21-7d10-8a11-2b3c4d5e6f70"
	start(grandRun, "2026-12-17T12:00:02Z", &child)
	grandchild, ok := e.ResolveProcessParent(testPiSession, grandRun)
	if !ok || grandchild.TraceID != root.TraceID || grandchild.SpanID == child.SpanID {
		t.Fatalf("grandchild ref=%+v, child=%+v, active=%v", grandchild, child, ok)
	}
	end(grandRun, "2026-12-17T12:00:03Z")
	end(childRun, "2026-12-17T12:00:04Z")
	end(testPiRun, "2026-12-17T12:00:05Z")
	byID := map[string]parsedOTLPSpan{}
	for _, span := range spans {
		byID[span.spanID] = span
	}
	rootSpan, rootOK := byID[root.SpanID]
	childSpan, childOK := byID[child.SpanID]
	grandSpan, grandOK := byID[grandchild.SpanID]
	if len(spans) != 3 || !rootOK || !childOK || !grandOK || rootSpan.parentSpanID != "" || childSpan.traceID != rootSpan.traceID || childSpan.parentSpanID != rootSpan.spanID || grandSpan.traceID != childSpan.traceID || grandSpan.parentSpanID != childSpan.spanID {
		t.Fatalf("unexpected root/child/grandchild span lineage: %+v", spans)
	}
}

func TestPiRunSpanExporterKeepsUnvalidatedRunsUnlinked(t *testing.T) {
	var spans []parsedOTLPSpan
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		span, err := parseOTLPJSONContract(body)
		if err != nil {
			t.Errorf("invalid fake-receiver span: %v", err)
		}
		spans = append(spans, span)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "fake-local-token")
	e.endpoint = server.URL + "/v1/traces"
	root := ProcessParentRef{TraceSessionID: testPiSession, AgentRunID: testPiRun, TraceID: "11223344556677889900aabbccddeeff", SpanID: "1122334455667788"}
	event := piEvent("start", "2026-12-17T12:00:00Z")
	event.Parent = &root // absent/failed runtime validation is represented by no parent
	// Invalid parent coordinates are never linked by the exporter.
	root.TraceID = ""
	if !e.RecordPiRunLifecycle(event) {
		t.Fatal("unlinked start rejected")
	}
	if !e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:01Z")) {
		t.Fatal("unlinked end rejected")
	}
	if len(spans) != 1 || spans[0].parentSpanID != "" {
		t.Fatalf("unvalidated run was linked: %+v", spans)
	}
}

func TestPiRunSpanParserContractRejectsProtoJSONBase64IDs(t *testing.T) {
	payload := []byte(`{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"AAECAwQFBgcICQoLDA0ODw==","spanId":"AAECAwQFBgc=","startTimeUnixNano":"1","endTimeUnixNano":"2"}]}]}]}`)
	if _, err := parseOTLPJSONContract(payload); err == nil {
		t.Fatal("base64 protojson IDs passed hex-only receiver contract")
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

func TestPiRunLifecycleAcceptsRunLongerThanTenMinutes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "token")
	e.endpoint = server.URL + "/v1/traces"
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("start rejected")
	}
	// Simulate an 11-minute-old pending start without waiting in real time.
	key := testPiSession + "/" + testPiRun
	e.mu.Lock()
	pair := e.pairs[key]
	pair.receivedAt = time.Now().Add(-11 * time.Minute)
	e.pairs[key] = pair
	e.mu.Unlock()
	if !e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:11:00Z")) {
		t.Fatal("matching end for a run longer than ten minutes was rejected")
	}
	if got := e.ExpiredUnmatchedStarts(); got != 0 {
		t.Fatalf("expired unmatched starts = %d, want 0", got)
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
	if got := e.ExpiredUnmatchedStarts(); got != piRunPairLimit {
		t.Fatalf("expired unmatched starts = %d, want %d", got, piRunPairLimit)
	}
}

func TestPiRunSpanStatusReportsHTTPFailureWithoutResponseBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "sensitive backend detail")
	}))
	defer server.Close()
	e := NewPiRunSpanExporter(func() bool { return true }, "", "token")
	e.endpoint = server.URL + "/v1/traces"
	if !e.RecordPiRunLifecycle(piEvent("start", "2026-12-17T12:00:00Z")) {
		t.Fatal("start rejected")
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:01Z")) {
		t.Fatal("HTTP failure reported success")
	}
	status := e.PiRunSpanStatus()
	if status.EventsReceived != 2 || status.EventsRejected != 0 || status.StartsAccepted != 1 || status.EndsPaired != 1 || status.ExportAttempts != 1 || status.ExportsAccepted != 0 || status.ExportsFailed != 1 || status.PendingStarts != 0 || status.LastResult != "http_error" || status.LastHTTPStatus != http.StatusForbidden {
		t.Fatalf("run span status = %+v", status)
	}
	if strings.Contains(fmt.Sprintf("%+v", status), "sensitive backend detail") {
		t.Fatalf("response body leaked in status: %+v", status)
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
	status := e.PiRunSpanStatus()
	if status.ExportAttempts != 1 || status.ExportsFailed != 1 || status.LastResult != "transport_error" || status.LastHTTPStatus != 0 {
		t.Fatalf("transport failure status = %+v", status)
	}
	if e.RecordPiRunLifecycle(piEvent("end", "2026-12-17T12:00:02Z")) {
		t.Fatal("duplicate end retried")
	}
	if got := e.PiRunSpanStatus().ExportAttempts; got != 1 {
		t.Fatalf("duplicate end increased export attempts to %d", got)
	}
}
