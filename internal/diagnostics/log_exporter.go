package diagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"go.opentelemetry.io/otel/trace"
	collectlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

const logScopeName = "kei-connector-runtime/diagnostics"

type logExporter struct {
	client   collectlogs.LogsServiceClient
	conn     *grpc.ClientConn
	headers  metadata.MD
	resource *resourcepb.Resource
	config   Config
	queue    chan *logspb.LogRecord
	wake     chan struct{}
	stop     chan struct{}
	done     chan struct{}
	runCtx   context.Context
	cancel   context.CancelFunc
	closed   atomic.Bool
	stopOnce sync.Once
	mu       sync.Mutex
	stopCtx  context.Context
	lastErr  error
}

func newLogExporter(target string, insecureEndpoint bool, headers map[string]string, cfg Config) (*logExporter, error) {
	var transport credentials.TransportCredentials
	if insecureEndpoint {
		transport = insecure.NewCredentials()
	} else {
		transport = credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})
	}
	conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(transport))
	if err != nil {
		return nil, err
	}
	runCtx, cancel := context.WithCancel(context.Background())
	exporter := &logExporter{
		client:  collectlogs.NewLogsServiceClient(conn),
		conn:    conn,
		headers: metadata.New(headers),
		config:  cfg,
		queue:   make(chan *logspb.LogRecord, cfg.MaxQueueSize),
		wake:    make(chan struct{}, 1),
		stop:    make(chan struct{}),
		done:    make(chan struct{}),
		runCtx:  runCtx,
		cancel:  cancel,
	}
	go exporter.run()
	return exporter, nil
}

func resourceAttributes(serviceName string) *resourcepb.Resource {
	return &resourcepb.Resource{Attributes: []*commonpb.KeyValue{
		stringKeyValue("service.name", serviceName),
	}}
}

func (e *logExporter) Enqueue(event ToolOutcome, spanContext trace.SpanContext, includeDuration bool) {
	if e == nil {
		return
	}
	traceID, spanID := spanContext.TraceID(), spanContext.SpanID()
	now := uint64(time.Now().UnixNano())
	record := &logspb.LogRecord{
		TimeUnixNano:         now,
		ObservedTimeUnixNano: now,
		SeverityNumber:       logspb.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText:         "INFO",
		EventName:            "tool.execution",
		Body:                 stringValue("tool.execution"),
		Attributes: []*commonpb.KeyValue{
			stringKeyValue("harness.name", string(event.Harness)),
			stringKeyValue("tool.name", event.ToolName),
			stringKeyValue("tool.operation", "execute"),
			stringKeyValue("operation.outcome", string(event.Outcome)),
		},
	}
	if includeDuration {
		record.Attributes = append(record.Attributes, intKeyValue("duration_ms", event.Duration.Milliseconds()))
	}
	if spanContext.IsValid() {
		record.TraceId = traceID[:]
		record.SpanId = spanID[:]
		record.Flags = uint32(spanContext.TraceFlags())
	}
	if event.Outcome == OutcomeError {
		record.SeverityNumber = logspb.SeverityNumber_SEVERITY_NUMBER_ERROR
		record.SeverityText = "ERROR"
		record.Attributes = append(record.Attributes, stringKeyValue("error.code", string(event.ErrorCode)))
	}
	e.mu.Lock()
	if e.closed.Load() {
		e.mu.Unlock()
		return
	}
	queued := false
	select {
	case e.queue <- record:
		queued = true
	default:
		// Diagnostic logs are intentionally dropped when the bounded queue is full.
	}
	wake := queued && len(e.queue) >= e.config.MaxExportBatchSize
	e.mu.Unlock()
	if wake {
		select {
		case e.wake <- struct{}{}:
		default:
		}
	}
}

func (e *logExporter) run() {
	ticker := time.NewTicker(e.config.BatchInterval)
	defer ticker.Stop()
	defer close(e.done)
	for {
		select {
		case <-e.stop:
			e.mu.Lock()
			ctx := e.stopCtx
			e.mu.Unlock()
			if ctx == nil {
				ctx = context.Background()
			}
			e.flush(ctx, true)
			return
		case <-ticker.C:
			e.flush(e.runCtx, true)
		case <-e.wake:
			e.flush(e.runCtx, false)
		}
	}
}

func (e *logExporter) flush(ctx context.Context, flushPartial bool) {
	for {
		if ctx.Err() != nil || (!flushPartial && len(e.queue) < e.config.MaxExportBatchSize) {
			return
		}
		batch := make([]*logspb.LogRecord, 0, e.config.MaxExportBatchSize)
		for len(batch) < e.config.MaxExportBatchSize {
			select {
			case record := <-e.queue:
				batch = append(batch, record)
			default:
				goto batchDrained
			}
		}
	batchDrained:
		if len(batch) == 0 {
			return
		}
		if err := e.exportWithRetry(ctx, batch); err != nil {
			e.mu.Lock()
			e.lastErr = errors.New("OTLP log export failed")
			e.mu.Unlock()
			if ctx.Err() != nil {
				return
			}
		}
		if !flushPartial && len(e.queue) < e.config.MaxExportBatchSize {
			return
		}
	}
}

func (e *logExporter) exportWithRetry(ctx context.Context, batch []*logspb.LogRecord) error {
	request := &collectlogs.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource: e.resource,
		ScopeLogs: []*logspb.ScopeLogs{{
			Scope:      &commonpb.InstrumentationScope{Name: logScopeName},
			LogRecords: batch,
		}},
	}}}
	started := time.Now()
	delay := e.config.Retry.InitialInterval
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		attemptCtx, cancel := context.WithTimeout(ctx, e.config.ExportTimeout)
		attemptCtx = metadata.NewOutgoingContext(attemptCtx, e.headers)
		_, err := e.client.Export(attemptCtx, request)
		cancel()
		if err == nil {
			return nil
		}
		if !e.config.Retry.Enabled || !retryable(err) || time.Since(started) >= e.config.Retry.MaxElapsedTime {
			return err
		}
		remaining := e.config.Retry.MaxElapsedTime - time.Since(started)
		if delay > remaining {
			delay = remaining
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if delay < e.config.Retry.MaxInterval {
			delay *= 2
			if delay > e.config.Retry.MaxInterval {
				delay = e.config.Retry.MaxInterval
			}
		}
	}
}

func retryable(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Aborted:
		return true
	default:
		return false
	}
}

// Shutdown sends what is left until ctx ends. An export under way is not
// cancelled before that: its records are off the queue and would be lost.
func (e *logExporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.mu.Lock()
	e.stopCtx = ctx
	e.closed.Store(true)
	e.mu.Unlock()
	defer e.cancel()
	e.stopOnce.Do(func() { close(e.stop) })
	select {
	case <-e.done:
		_ = e.conn.Close()
		e.mu.Lock()
		err := e.lastErr
		e.mu.Unlock()
		return err
	case <-ctx.Done():
		_ = e.conn.Close()
		return ctx.Err()
	}
}

func stringKeyValue(key, value string) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: stringValue(value)}
}

func stringValue(value string) *commonpb.AnyValue {
	return &commonpb.AnyValue{Value: &commonpb.AnyValue_StringValue{StringValue: value}}
}

func intKeyValue(key string, value int64) *commonpb.KeyValue {
	return &commonpb.KeyValue{Key: key, Value: &commonpb.AnyValue{Value: &commonpb.AnyValue_IntValue{IntValue: value}}}
}
