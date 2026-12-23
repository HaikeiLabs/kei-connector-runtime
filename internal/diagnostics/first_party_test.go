package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	collectlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	"io"
	"net"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
)

type diagnosticTransport func(*http.Request) (*http.Response, error)

func (f diagnosticTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// No worker: deterministic queue/drop and transport tests without live traffic.
func testFirstParty(transport diagnosticTransport) *FirstPartyExporter {
	return &FirstPartyExporter{client: &http.Client{Transport: transport, Timeout: firstPartyTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, token: "installation-secret-canary", eligible: func() bool { return true }, queue: make(chan *logspb.LogRecord, firstPartyQueueSize), stop: make(chan struct{}), done: make(chan struct{}), delivery: newFirstPartyDeliveryStats()}
}
func completion() ToolOutcome {
	return ToolOutcome{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeSuccess}
}
func response(status int) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("raw-error-canary"))}
}

func TestFirstPartyDeliveryStatusIsBoundedAndContentFree(t *testing.T) {
	e := testFirstParty(func(*http.Request) (*http.Response, error) { return response(http.StatusCreated), nil })
	if !e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("completion was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	status := e.DeliveryStatus()
	if status.RecordsQueued != 1 || status.RecordsAccepted != 1 || status.Attempts != 1 || status.LastResult != "accepted" || status.LastHTTPStatus != http.StatusCreated || status.LastSuccessAt == nil {
		t.Fatalf("delivery status = %+v", status)
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{"installation-secret-canary", "raw-error-canary", "shell", "args", "path"} {
		if strings.Contains(string(encoded), forbidden) {
			t.Fatalf("status leaked %q: %s", forbidden, encoded)
		}
	}

	failed := testFirstParty(func(*http.Request) (*http.Response, error) { return response(http.StatusServiceUnavailable), nil })
	if !failed.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("completion was not queued for failed delivery")
	}
	failed.sendBatch(context.Background(), <-failed.queue)
	failureStatus := failed.DeliveryStatus()
	if failureStatus.RecordsFailed != 1 || failureStatus.LastResult != "http_error" || failureStatus.LastHTTPStatus != http.StatusServiceUnavailable {
		t.Fatalf("failed delivery status = %+v", failureStatus)
	}
}

func TestFirstPartyEligibilityAndLocalOptOut(t *testing.T) {
	if NewFirstParty(nil, "", "token") != nil {
		t.Fatal("missing eligibility check enabled first-party diagnostics")
	}
	for _, token := range []string{"", " ", "bad\r\ntoken"} {
		if NewFirstParty(func() bool { return true }, "", token) != nil {
			t.Fatal("invalid token accepted")
		}
	}
	if NewFirstParty(func() bool { return true }, "true", "token") != nil {
		t.Fatal("local opt-out did not veto first-party diagnostics")
	}
	if NewFirstParty(func() bool { return true }, "false", "token") == nil {
		t.Fatal("false local opt-out disabled first-party diagnostics")
	}
	eligible := false
	e := NewFirstParty(func() bool { return eligible }, "", "token")
	if e == nil || cap(e.queue) != 64 || e.client.Timeout != 500*time.Millisecond {
		t.Fatal("incorrect defaults")
	}
	if e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("ineligible event was enqueued")
	}
	if e.client.CheckRedirect(&http.Request{}, nil) != http.ErrUseLastResponse {
		t.Fatal("redirects permitted")
	}
	e.Shutdown(context.Background())
}

func TestFirstPartyExactProfile(t *testing.T) {
	var bodies []map[string]any
	e := testFirstParty(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != firstPartyURL || r.Method != "POST" || r.Header.Get("Authorization") != "Bearer installation-secret-canary" || r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("wrong request: %v", r.URL)
		}
		body, _ := io.ReadAll(r.Body)
		for _, forbidden := range []string{"installation-secret-canary", "traceId", "spanId", "flags", "observedTimeUnixNano", "eventName", "duration", "session", "policy", "path", "args", "result", "raw-error"} {
			if strings.Contains(string(body), forbidden) {
				t.Fatalf("prohibited %s: %s", forbidden, body)
			}
		}
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			t.Fatal(err)
		}
		bodies = append(bodies, decoded)
		return response(200), nil
	})
	cases := []ToolOutcome{
		{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessCodex, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessOpenCode, ToolName: "shell", Outcome: OutcomeUnknown},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessPi, ToolName: "shell", Outcome: OutcomeUnknown},
	}
	for _, event := range cases {
		event.Duration = time.Second
		if !e.RecordToolOutcomeLog(event, TraceRef{}) {
			t.Fatalf("rejected completion: %+v", event)
		}
		e.sendBatch(context.Background(), <-e.queue)
	}
	for i, body := range bodies {
		logs := body["resourceLogs"].([]any)[0].(map[string]any)
		scopes := logs["scopeLogs"].([]any)[0].(map[string]any)
		record := scopes["logRecords"].([]any)[0].(map[string]any)
		nanos := record["timeUnixNano"]
		if _, ok := nanos.(string); !ok {
			t.Fatal("timestamp not decimal string")
		}
		delete(record, "timeUnixNano")
		attr := func(k, v string) any { return map[string]any{"key": k, "value": map[string]any{"stringValue": v}} }
		event := cases[i]
		harness := string(event.Harness)
		attrs := []any{attr("event.name", "tool_execution_end"), attr("kei.harness.name", harness), attr("kei.tool.name", "shell"), attr("operation.outcome", string(event.Outcome))}
		severity, text := float64(9), "INFO"
		if event.Outcome == OutcomeError {
			attrs = append(attrs, attr("error.category", "tool_execution"), attr("error.code", "execution_failed"))
			severity, text = 17, "ERROR"
		}
		expected := map[string]any{"resourceLogs": []any{map[string]any{
			"resource":  map[string]any{"attributes": []any{attr("service.name", "kei-connector-runtime"), attr("service.namespace", "kei")}},
			"scopeLogs": []any{map[string]any{"scope": map[string]any{"name": logScopeName}, "logRecords": []any{map[string]any{"severityNumber": severity, "severityText": text, "body": map[string]any{"stringValue": harness + ".tool_execution_end"}, "attributes": attrs}}}},
		}}}
		if !reflect.DeepEqual(body, expected) {
			t.Fatalf("profile mismatch:\n%v\nwant %v", body, expected)
		}
	}
}

func TestFirstPartyExporterDropsQueuedEventsAfterEligibilityRevoked(t *testing.T) {
	eligible := true
	calls := 0
	e := testFirstParty(func(*http.Request) (*http.Response, error) {
		calls++
		return response(200), nil
	})
	e.eligible = func() bool { return eligible }
	if !e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("eligible event was not queued")
	}
	eligible = false
	e.sendBatch(context.Background(), <-e.queue)
	if calls != 0 {
		t.Fatalf("event delivered after eligibility was revoked: calls=%d", calls)
	}
}

func TestFirstPartyRetryAndDrop(t *testing.T) {
	for _, tc := range []struct{ status, calls int }{{200, 1}, {400, 1}, {401, 1}, {302, 1}, {429, 2}, {503, 2}, {0, 2}} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			calls := 0
			e := testFirstParty(func(*http.Request) (*http.Response, error) {
				calls++
				if tc.status == 0 {
					return nil, errors.New("secret raw transport error")
				}
				return response(tc.status), nil
			})
			e.RecordToolOutcomeLog(completion(), TraceRef{})
			e.sendBatch(context.Background(), <-e.queue)
			if calls != tc.calls {
				t.Fatalf("calls=%d want=%d", calls, tc.calls)
			}
		})
	}
	batches := 0
	e := testFirstParty(func(r *http.Request) (*http.Response, error) {
		var body struct {
			ResourceLogs []struct{ ScopeLogs []struct{ LogRecords []any } }
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if n := len(body.ResourceLogs[0].ScopeLogs[0].LogRecords); n != 16 {
			t.Fatalf("batch=%d", n)
		}
		batches++
		return response(503), nil
	})
	for i := 0; i < 64; i++ {
		if !e.RecordToolOutcomeLog(completion(), TraceRef{}) {
			t.Fatal("early drop")
		}
	}
	if e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("queue not bounded")
	}
	e.drain(context.Background())
	if batches != 8 || len(e.queue) != 0 {
		t.Fatalf("retry/drop batches=%d queue=%d", batches, len(e.queue))
	}
	for _, event := range []ToolOutcome{{Harness: HarnessCodex, ToolName: "read", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed}, {Harness: HarnessCursor, ToolName: "read", Outcome: OutcomeSuccess}, {Harness: HarnessClaudeCode, ToolName: "/private/path", Outcome: OutcomeSuccess}, {Harness: HarnessClaudeCode, ToolName: "read", Outcome: OutcomeUnknown}, {Harness: HarnessClaudeCode, ToolName: "read", Outcome: OutcomeError, ErrorCode: "raw secret"}} {
		if e.RecordToolOutcomeLog(event, TraceRef{}) {
			t.Fatal("accepted prohibited event")
		}
	}
}

func TestFirstPartyTimeoutIsolation(t *testing.T) {
	e := testFirstParty(func(r *http.Request) (*http.Response, error) { <-r.Context().Done(); return nil, r.Context().Err() })
	started := time.Now()
	e.RecordToolOutcomeLog(completion(), TraceRef{})
	e.sendBatch(context.Background(), <-e.queue)
	if time.Since(started) > time.Second {
		t.Fatal("unbounded timeout")
	}
	// A dead sink cannot prevent subsequent enqueueing.
	if !e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("failure poisoned producer")
	}
	go e.run()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Shutdown(ctx)
	if e.RecordToolOutcomeLog(completion(), TraceRef{}) {
		t.Fatal("accepted after shutdown")
	}
}

func TestFirstPartyTokenNeverReachesCustomer(t *testing.T) {
	// Observe customer gRPC metadata independently of its payload.
	endpoint, stop := customerMetadataReceiver(t, func(ctx context.Context) {
		md, _ := metadata.FromIncomingContext(ctx)
		if len(md.Get("authorization")) != 0 {
			t.Error("installation token on customer endpoint")
		}
	})
	defer stop()
	customer, err := NewLogsOnly(context.Background(), testConfig(endpoint))
	if err != nil {
		t.Fatal(err)
	}
	first := testFirstParty(func(*http.Request) (*http.Response, error) { return response(503), nil })
	first.RecordToolOutcomeLog(completion(), TraceRef{})
	first.drain(context.Background())
	customer.RecordToolOutcomeLog(completion(), TraceRef{})
	if err := customer.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func customerMetadataReceiver(t *testing.T, inspect func(context.Context)) (string, func()) {
	t.Helper()
	// grpc server options cannot be retrofitted onto the shared fixture.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		inspect(ctx)
		return handler(ctx, req)
	}))
	collectlogs.RegisterLogsServiceServer(server, &logReceiver{state: &otlpReceiver{t: t}})
	go server.Serve(listener)
	return "http://" + listener.Addr().String(), server.Stop
}
