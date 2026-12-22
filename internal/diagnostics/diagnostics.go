package diagnostics

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/credentials"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/outcome"
)

// Harness is a bounded identifier for a supported caller; it is not inferred
// from telemetry payloads.
type Harness string

const (
	HarnessClaudeCode Harness = "claude-code"
	HarnessCodex      Harness = "codex"
	HarnessCursor     Harness = "cursor"
	HarnessOpenCode   Harness = "opencode"
	HarnessPi         Harness = "pi"
)

// Outcome and ErrorCode are the observed tool-execution vocabulary, moved to
// the leaf package internal/outcome (HAI-1408). The aliases keep every
// existing diagnostics caller compiling.
type Outcome = outcome.Outcome

const (
	OutcomeSuccess = outcome.OutcomeSuccess
	OutcomeError   = outcome.OutcomeError
	OutcomeUnknown = outcome.OutcomeUnknown
)

type ErrorCode = outcome.ErrorCode

const (
	ErrorTimeout         = outcome.ErrorTimeout
	ErrorCancelled       = outcome.ErrorCancelled
	ErrorExecutionFailed = outcome.ErrorExecutionFailed
	ErrorUnavailable     = outcome.ErrorUnavailable
	ErrorUnknown         = outcome.ErrorUnknown
)

// ToolOutcome contains only approved, content-free lifecycle fields. It has no
// payload, arguments, result, URL, or arbitrary attribute map by design.
type ToolOutcome struct {
	Harness   Harness
	ToolName  string
	Outcome   Outcome
	ErrorCode ErrorCode
	Duration  time.Duration
}

// Exporter emits sampled diagnostic spans and structured logs through separate
// OTLP exporters. It never writes to or changes the required audit path.
type Exporter struct {
	traces *sdktrace.TracerProvider
	logs   *logExporter
	tracer trace.Tracer
	config Config
}

// New creates a bounded OTLP exporter. An empty endpoint produces a no-op
// exporter and performs no network setup.
func New(ctx context.Context, cfg Config) (*Exporter, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Endpoint == "" {
		return &Exporter{}, nil
	}
	target, insecure, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	headers := normalizedHeaders(cfg.Headers)
	traceOpts := []otlptracegrpc.Option{
		otlptracegrpc.WithEndpoint(target),
		otlptracegrpc.WithHeaders(headers),
		otlptracegrpc.WithTimeout(cfg.ExportTimeout),
		otlptracegrpc.WithRetry(otlptracegrpc.RetryConfig(cfg.Retry)),
	}
	if insecure {
		traceOpts = append(traceOpts, otlptracegrpc.WithInsecure())
	} else {
		traceOpts = append(traceOpts, otlptracegrpc.WithTLSCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})))
	}

	traceExporter, err := otlptracegrpc.New(ctx, traceOpts...)
	if err != nil {
		return nil, errors.New("create OTLP trace exporter")
	}
	logExporter, err := newLogExporter(target, insecure, headers, cfg)
	if err != nil {
		_ = traceExporter.Shutdown(ctx)
		return nil, errors.New("create OTLP log exporter")
	}
	res := resource.NewWithAttributes("", attribute.String("service.name", cfg.ServiceName))
	traceProvider := sdktrace.NewTracerProvider(
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.TraceIDRatioBased(cfg.SampleRatio)),
		sdktrace.WithBatcher(traceExporter,
			sdktrace.WithMaxQueueSize(cfg.MaxQueueSize),
			sdktrace.WithMaxExportBatchSize(cfg.MaxExportBatchSize),
			sdktrace.WithBatchTimeout(cfg.BatchInterval),
			sdktrace.WithExportTimeout(cfg.ExportTimeout),
		),
	)
	logExporter.resource = resourceAttributes(cfg.ServiceName)
	return &Exporter{
		traces: traceProvider,
		logs:   logExporter,
		tracer: traceProvider.Tracer("kei-connector-runtime/diagnostics"),
		config: cfg,
	}, nil
}

// NewLogsOnly creates a bounded OTLP logs exporter without constructing any
// trace exporter or tracer provider. It is used by hook producers that have no
// verified trace context and must not emit spans.
func NewLogsOnly(_ context.Context, cfg Config) (*Exporter, error) {
	if cfg.Endpoint == "" {
		return &Exporter{}, nil
	}
	target, insecureEndpoint, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	logs, err := newLogExporter(target, insecureEndpoint, normalizedHeaders(cfg.Headers), cfg)
	if err != nil {
		return nil, errors.New("create OTLP log exporter")
	}
	logs.resource = resourceAttributes(cfg.ServiceName)
	return &Exporter{logs: logs, config: cfg}, nil
}

// ContextWithTraceParent extracts only W3C trace context for correlation. A
// parent trace never provides identity or authorization context.
func ContextWithTraceParent(ctx context.Context, traceparent string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return propagation.TraceContext{}.Extract(ctx, propagation.MapCarrier{"traceparent": traceparent})
}

// Enabled reports whether this instance has an explicit configured endpoint.
func (e *Exporter) Enabled() bool {
	return e != nil && e.logs != nil
}

// RecordToolOutcome records one observed completion. False means disabled,
// invalid, or sampled out; exporter outages are handled asynchronously by the
// bounded processors and never returned to the caller.
func (e *Exporter) RecordToolOutcome(ctx context.Context, event ToolOutcome) bool {
	if e == nil || e.tracer == nil || e.logs == nil || !event.valid() {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	attrs := event.attributes()
	ctx, span := e.tracer.Start(ctx, "tool.execution", trace.WithAttributes(attrs...))
	defer span.End()
	if !span.IsRecording() {
		return false
	}
	if event.Outcome == OutcomeError {
		span.SetStatus(codes.Error, string(event.ErrorCode))
	}
	e.logs.Enqueue(event, span.SpanContext(), true)
	return true
}

// RecordToolOutcomeLog records a sampled lifecycle log without creating a span
// or attaching trace context. It is intended for harness callbacks whose
// verified contract exposes no trace context or duration. The trace argument
// is the daemon-resolved first-party TraceRef; the customer OTLP lane does
// not consume it and always records the zero-value projection.
func (e *Exporter) RecordToolOutcomeLog(event ToolOutcome, traceRef TraceRef) bool {
	if e == nil || e.logs == nil || !event.valid() || e.config.SampleRatio == 0 || rand.Float64() >= e.config.SampleRatio {
		return false
	}
	e.logs.Enqueue(event, trace.SpanContext{}, false)
	return true
}

// Shutdown flushes diagnostics best-effort using a deadline bounded by the
// configured export timeout. It does not affect audit delivery.
func (e *Exporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, e.config.ExportTimeout)
	defer cancel()
	var errs []error
	if e.logs != nil {
		if err := e.logs.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if e.traces != nil {
		if err := e.traces.Shutdown(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (event ToolOutcome) valid() bool {
	if !validHarness(event.Harness) || len(event.ToolName) > 64 || !validIdentifier(event.ToolName) || event.Duration < 0 || event.Duration > 24*time.Hour {
		return false
	}
	switch event.Outcome {
	case OutcomeSuccess, OutcomeUnknown:
		return event.ErrorCode == ""
	case OutcomeError:
		return validErrorCode(event.ErrorCode)
	default:
		return false
	}
}

func (event ToolOutcome) attributes() []attribute.KeyValue {
	attrs := []attribute.KeyValue{
		attribute.String("harness.name", string(event.Harness)),
		attribute.String("tool.name", event.ToolName),
		attribute.String("tool.operation", "execute"),
		attribute.String("operation.outcome", string(event.Outcome)),
		attribute.Int64("duration_ms", event.Duration.Milliseconds()),
	}
	if event.ErrorCode != "" {
		attrs = append(attrs, attribute.String("error.code", string(event.ErrorCode)))
	}
	return attrs
}

func validHarness(value Harness) bool {
	switch value {
	case HarnessClaudeCode, HarnessCodex, HarnessCursor, HarnessOpenCode, HarnessPi:
		return true
	default:
		return false
	}
}

func validErrorCode(value ErrorCode) bool {
	switch value {
	case ErrorTimeout, ErrorCancelled, ErrorExecutionFailed, ErrorUnavailable, ErrorUnknown:
		return true
	default:
		return false
	}
}

func normalizedHeaders(headers map[string]string) map[string]string {
	if len(headers) == 0 {
		return map[string]string{}
	}
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		out[strings.ToLower(key)] = value
	}
	return out
}
