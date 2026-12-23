package diagnostics

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	collectlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	collecttrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
)

type otlpReceiver struct {
	t          *testing.T
	mu         sync.Mutex
	traceCalls int
	logCalls   int
	failFirst  bool
	holdLogs   chan struct{} // if set, log exports wait until it is closed
	// Every accepted export, one after the other: records made a moment apart
	// can arrive in one export or in several.
	traceJSON []byte
	logsJSON  []byte
}

// encode fails the test when an export cannot be kept: without it, a check that
// something is absent would pass.
func (r *otlpReceiver) encode(signal string, req proto.Message) ([]byte, error) {
	payload, err := protojson.Marshal(req)
	if err != nil {
		r.t.Errorf("the fake receiver cannot encode the %s it got: %v", signal, err)
		return nil, status.Error(codes.Internal, "fake receiver cannot encode the export")
	}
	return payload, nil
}

type traceReceiver struct {
	collecttrace.UnimplementedTraceServiceServer
	state *otlpReceiver
}

func (r *traceReceiver) Export(_ context.Context, req *collecttrace.ExportTraceServiceRequest) (*collecttrace.ExportTraceServiceResponse, error) {
	r.state.mu.Lock()
	defer r.state.mu.Unlock()
	r.state.traceCalls++
	if r.state.failFirst && r.state.traceCalls == 1 {
		return nil, status.Error(codes.Unavailable, "temporary receiver failure")
	}
	payload, err := r.state.encode("traces", req)
	if err != nil {
		return nil, err
	}
	r.state.traceJSON = append(r.state.traceJSON, payload...)
	return &collecttrace.ExportTraceServiceResponse{}, nil
}

type logReceiver struct {
	collectlogs.UnimplementedLogsServiceServer
	state *otlpReceiver
}

func (r *logReceiver) Export(ctx context.Context, req *collectlogs.ExportLogsServiceRequest) (*collectlogs.ExportLogsServiceResponse, error) {
	r.state.mu.Lock()
	defer r.state.mu.Unlock()
	r.state.logCalls++
	if r.state.holdLogs != nil {
		r.state.mu.Unlock()
		select {
		case <-r.state.holdLogs:
		case <-ctx.Done():
		}
		r.state.mu.Lock()
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
	}
	if r.state.failFirst && r.state.logCalls == 1 {
		return nil, status.Error(codes.Unavailable, "temporary receiver failure")
	}
	payload, err := r.state.encode("logs", req)
	if err != nil {
		return nil, err
	}
	r.state.logsJSON = append(r.state.logsJSON, payload...)
	return &collectlogs.ExportLogsServiceResponse{}, nil
}

func startOTLPReceiver(t *testing.T, receiver *otlpReceiver) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	receiver.t = t
	server := grpc.NewServer()
	collecttrace.RegisterTraceServiceServer(server, &traceReceiver{state: receiver})
	collectlogs.RegisterLogsServiceServer(server, &logReceiver{state: receiver})
	served := make(chan error, 1)
	go func() { served <- server.Serve(listener) }()
	t.Cleanup(func() {
		server.Stop()
		// ErrServerStopped: the test ended before Serve began.
		if err := <-served; err != nil && !errors.Is(err, grpc.ErrServerStopped) {
			t.Errorf("the fake receiver stopped serving: %v", err)
		}
	})
	return "http://" + listener.Addr().String()
}

func testConfig(endpoint string) Config {
	cfg := DefaultConfig()
	cfg.Endpoint = endpoint
	cfg.SampleRatio = 1
	cfg.MaxQueueSize = 32
	cfg.MaxExportBatchSize = 8
	cfg.BatchInterval = 10 * time.Millisecond
	cfg.ExportTimeout = time.Second
	cfg.Retry.InitialInterval = 5 * time.Millisecond
	cfg.Retry.MaxInterval = 10 * time.Millisecond
	cfg.Retry.MaxElapsedTime = 250 * time.Millisecond
	return cfg
}

func TestNewDisabledWithoutExplicitEndpoint(t *testing.T) {
	exporter, err := New(context.Background(), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if exporter.Enabled() || exporter.RecordToolOutcome(context.Background(), ToolOutcome{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess}) {
		t.Fatal("endpoint-free exporter unexpectedly enabled diagnostics")
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestEndpointRequiresTLSExceptLoopback(t *testing.T) {
	for _, endpoint := range []string{
		"http://collector.example:4317",
		"https://user:secret@collector.example:4317",
		"https://collector.example:4317/path",
		"https://collector.example:4317?token=secret",
		"ftp://localhost:4317",
		"http://localhost:99999",
	} {
		if _, _, err := endpointTarget(endpoint); err == nil {
			t.Errorf("endpointTarget(%q) unexpectedly accepted", endpoint)
		}
	}
	for _, endpoint := range []string{"http://127.0.0.1:4317", "http://localhost:4317", "https://collector.example:4317"} {
		if _, _, err := endpointTarget(endpoint); err != nil {
			t.Errorf("endpointTarget(%q): %v", endpoint, err)
		}
	}
}

func TestConfigFromEnvIsExplicitAndBounded(t *testing.T) {
	values := map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector.example:4317"}
	getenv := func(key string) string { return values[key] }
	if _, enabled, err := ConfigFromEnv(getenv); err != nil || enabled {
		t.Fatalf("generic OTel env enabled exporter: enabled=%v err=%v", enabled, err)
	}
	values[EndpointEnv] = "http://127.0.0.1:4317"
	values[HeadersEnv] = "authorization=Bearer synthetic-token,x-tenant=runtime"
	values[SampleRatioEnv] = "0.25"
	values[MaxQueueSizeEnv] = "64"
	cfg, enabled, err := ConfigFromEnv(getenv)
	if err != nil || !enabled {
		t.Fatalf("ConfigFromEnv: enabled=%v err=%v", enabled, err)
	}
	if cfg.SampleRatio != 0.25 || cfg.MaxQueueSize != 64 || cfg.Headers["authorization"] != "Bearer synthetic-token" {
		t.Fatalf("unexpected parsed config: %+v", cfg)
	}
	values[HeadersEnv] = "authorization=synthetic-secret\r\nheader"
	if _, _, err := ConfigFromEnv(getenv); err == nil || strings.Contains(err.Error(), "synthetic-secret") {
		t.Fatalf("invalid header error leaked configuration: %v", err)
	}
}

func TestExportContentFreeSpanAndLogWithRetry(t *testing.T) {
	receiver := &otlpReceiver{failFirst: true}
	endpoint := startOTLPReceiver(t, receiver)
	cfg := testConfig(endpoint)
	cfg.Headers = map[string]string{"authorization": "Bearer synthetic-test-token"}
	exporter, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !exporter.Enabled() {
		t.Fatal("explicitly configured exporter is disabled")
	}
	parent := ContextWithTraceParent(context.Background(), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if !exporter.RecordToolOutcome(parent, ToolOutcome{
		Harness: HarnessPi, ToolName: "read_file", Outcome: OutcomeSuccess, Duration: 123 * time.Millisecond,
	}) {
		t.Fatal("valid completion was not recorded")
	}
	if !exporter.RecordToolOutcome(parent, ToolOutcome{
		Harness: HarnessCodex, ToolName: "write_file", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed, Duration: 250 * time.Millisecond,
	}) {
		t.Fatal("bounded error completion was not recorded")
	}
	if exporter.RecordToolOutcome(context.Background(), ToolOutcome{
		Harness: HarnessPi, ToolName: "read_file secret-payload-canary", Outcome: OutcomeError, ErrorCode: ErrorCode("secret-exception-canary"),
	}) {
		t.Fatal("unbounded content-bearing fields were accepted")
	}
	if exporter.RecordToolOutcome(context.Background(), ToolOutcome{
		Harness: HarnessPi, ToolName: "read_file", Outcome: OutcomeError, ErrorCode: ErrorCode("permission_denied"),
	}) {
		t.Fatal("authorization denial was accepted as a tool-execution outcome")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := exporter.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	if receiver.traceCalls < 2 || receiver.logCalls < 2 {
		t.Fatalf("transient failures were not retried: trace calls=%d log calls=%d", receiver.traceCalls, receiver.logCalls)
	}
	traceID, err := hex.DecodeString("4bf92f3577b34da6a3ce929d0e0e4736")
	if err != nil {
		t.Fatal(err)
	}
	encodedTraceID := base64.StdEncoding.EncodeToString(traceID)
	for signal, payload := range map[string][]byte{"traces": receiver.traceJSON, "logs": receiver.logsJSON} {
		text := string(payload)
		if len(payload) == 0 || !strings.Contains(text, "read_file") || !strings.Contains(text, "write_file") || !strings.Contains(text, "tool.execution") || !strings.Contains(text, "duration_ms") || !strings.Contains(text, "execution_failed") {
			t.Errorf("%s payload missing approved lifecycle fields: %s", signal, text)
		}
		if !strings.Contains(text, encodedTraceID) {
			t.Errorf("%s payload lost the W3C traceparent context: %s", signal, text)
		}
		for _, canary := range []string{"secret-payload-canary", "secret-exception-canary", "synthetic-test-token"} {
			if strings.Contains(text, canary) {
				t.Errorf("%s payload contains a prohibited canary", signal)
			}
		}
	}
}

func TestRecordToolOutcomeLogEmitsNoSpanContextOrDuration(t *testing.T) {
	receiver := &otlpReceiver{}
	exporter, err := NewLogsOnly(context.Background(), testConfig(startOTLPReceiver(t, receiver)))
	if err != nil {
		t.Fatal(err)
	}
	if !exporter.Enabled() {
		t.Fatal("log-only exporter is disabled")
	}
	if exporter.RecordToolOutcome(context.Background(), ToolOutcome{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeSuccess}) {
		t.Fatal("log-only exporter accepted a span outcome")
	}
	if !exporter.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeSuccess}, TraceRef{}) {
		t.Fatal("valid log-only outcome was not accepted")
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	receiver.mu.Lock()
	defer receiver.mu.Unlock()
	if receiver.traceCalls != 0 || receiver.logCalls != 1 {
		t.Fatalf("log-only export calls: traces=%d logs=%d", receiver.traceCalls, receiver.logCalls)
	}
	payload := string(receiver.logsJSON)
	for _, forbidden := range []string{"traceId", "spanId", "duration_ms", "tool_input", "tool_response", "secret-canary"} {
		if strings.Contains(payload, forbidden) {
			t.Errorf("log-only payload contains %q: %s", forbidden, payload)
		}
	}
	for _, required := range []string{"claude", "shell", "success", "tool.execution"} {
		if !strings.Contains(payload, required) {
			t.Errorf("log-only payload missing %q: %s", required, payload)
		}
	}
}

func TestSamplingAndOutageAreBestEffort(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := "http://" + listener.Addr().String()
	_ = listener.Close()
	cfg := testConfig(endpoint)
	cfg.SampleRatio = 0
	exporter, err := New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	parent := ContextWithTraceParent(context.Background(), "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	if exporter.RecordToolOutcome(parent, ToolOutcome{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess}) {
		t.Fatal("zero sampling ratio recorded an event despite a sampled remote parent")
	}
	if err := exporter.Shutdown(context.Background()); err != nil {
		t.Fatalf("sampling-out exporter shutdown: %v", err)
	}

	cfg.SampleRatio = 1
	exporter, err = New(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for i := 0; i < 1000; i++ {
		if !exporter.RecordToolOutcome(context.Background(), ToolOutcome{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess}) {
			t.Fatalf("event %d was not accepted", i)
		}
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("outage blocked best-effort emission for %s", elapsed)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_ = exporter.Shutdown(ctx)
}

func TestConfigBounds(t *testing.T) {
	cfg := testConfig("http://127.0.0.1:4317")
	cfg.MaxQueueSize = maxQueueSize + 1
	if _, err := New(context.Background(), cfg); err == nil {
		t.Fatal("unbounded queue configuration was accepted")
	}
	cfg = testConfig("http://127.0.0.1:4317")
	cfg.MaxExportBatchSize = cfg.MaxQueueSize + 1
	if _, err := New(context.Background(), cfg); err == nil {
		t.Fatal("batch larger than queue was accepted")
	}
}

// shutdownDuringExport calls Shutdown while the first export of one log record
// is under way, and returns its result after calling release.
func shutdownDuringExport(t *testing.T, receiver *otlpReceiver, cfg Config, limit time.Duration, release func()) (*Exporter, error) {
	t.Helper()
	exporter, err := NewLogsOnly(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !exporter.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessPi, ToolName: "read_file", Outcome: OutcomeSuccess}, TraceRef{}) {
		t.Fatal("valid completion was not recorded")
	}
	waitFor(t, "the first export", func() bool {
		receiver.mu.Lock()
		defer receiver.mu.Unlock()
		return receiver.logCalls > 0
	})
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	result := make(chan error, 1)
	go func() { result <- exporter.Shutdown(ctx) }()
	waitFor(t, "Shutdown to begin", exporter.logs.closed.Load)
	time.Sleep(20 * time.Millisecond)
	release()
	select {
	case err := <-result:
		return exporter, err
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown did not return")
		return nil, nil
	}
}

func waitFor(t *testing.T, what string, done func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !done(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// TestShutdownFinishesTheExportUnderWay: records already taken off the queue
// arrive, and arrive once.
func TestShutdownFinishesTheExportUnderWay(t *testing.T) {
	for _, state := range []string{"sending", "waiting to try again"} {
		t.Run(state, func(t *testing.T) {
			receiver := &otlpReceiver{}
			release := func() {}
			if state == "sending" {
				receiver.holdLogs = make(chan struct{})
				release = func() { close(receiver.holdLogs) }
			} else {
				receiver.failFirst = true
			}
			cfg := testConfig(startOTLPReceiver(t, receiver))
			cfg.Retry.InitialInterval, cfg.Retry.MaxInterval = 200*time.Millisecond, 200*time.Millisecond
			cfg.Retry.MaxElapsedTime = time.Second
			if _, err := shutdownDuringExport(t, receiver, cfg, time.Second, release); err != nil {
				t.Errorf("Shutdown: %v", err)
			}
			receiver.mu.Lock()
			defer receiver.mu.Unlock()
			if n := strings.Count(string(receiver.logsJSON), "read_file"); n != 1 {
				t.Errorf("the record arrived %d times, want 1", n)
			}
		})
	}
}

// TestShutdownEndsAHangingExport: a receiver that never answers, or a long wait
// for the next try, holds Shutdown until its limit only, and the exporter then
// stops working.
func TestShutdownEndsAHangingExport(t *testing.T) {
	for name, receiver := range map[string]*otlpReceiver{
		"no answer":            {holdLogs: make(chan struct{})},
		"waiting to try again": {failFirst: true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := testConfig(startOTLPReceiver(t, receiver))
			cfg.ExportTimeout = 30 * time.Second
			cfg.Retry.InitialInterval, cfg.Retry.MaxInterval = 20*time.Second, 20*time.Second
			cfg.Retry.MaxElapsedTime = time.Minute
			started := time.Now()
			exporter, err := shutdownDuringExport(t, receiver, cfg, 200*time.Millisecond, func() {})
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("Shutdown: %v, want the limit", err)
			}
			if took := time.Since(started); took > 2*time.Second {
				t.Errorf("Shutdown took %s with a limit of 200ms", took)
			}
			select {
			case <-exporter.logs.done:
			case <-time.After(2 * time.Second):
				t.Error("the exporter still works after Shutdown")
			}
		})
	}
}
