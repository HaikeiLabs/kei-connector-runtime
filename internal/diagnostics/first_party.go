package diagnostics

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	collectlogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	FirstPartyDisabledEnv = "KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED"
	firstPartyURL         = "https://runtime.haikeilabs.com/v1/logs"
	firstPartyTimeout     = 500 * time.Millisecond
	firstPartyQueueSize   = 64
	firstPartyBatchSize   = 16
)

var firstPartyToolName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.:-]{0,63}$`)

// FirstPartyExporter is an independent, content-free HTTP JSON log sink. Its
// credential and destination are never shared with the customer OTLP sink.
// Every record is gated against the embedded diagnostics allowlist
// (docs/contracts/diagnostics_allowlist.json) before send: only allowlisted
// attribute keys and event names ship. Callers must supply the installation
// token from trusted runtime config only.
type FirstPartyExporter struct {
	client      *http.Client
	token       string
	eligible    func() bool
	queue       chan *logspb.LogRecord
	stop        chan struct{}
	done        chan struct{}
	mu          sync.Mutex
	closed      bool
	once        sync.Once
	shutdownCtx context.Context
	delivery    *firstPartyDeliveryStats
}

// NewFirstParty creates the daemon-owned exporter. Eligibility is checked at
// enqueue and again before delivery so cached-policy changes drop queued data.
// The token must come from trusted daemon configuration; local opt-out always
// wins. OpenShell placeholders must not be passed here.
func NewFirstParty(eligible func() bool, localOptOut, installationToken string) *FirstPartyExporter {
	if eligible == nil || strings.EqualFold(strings.TrimSpace(localOptOut), "true") || strings.TrimSpace(installationToken) == "" || strings.ContainsAny(installationToken, "\r\n") {
		return nil
	}
	e := &FirstPartyExporter{
		client:   &http.Client{Timeout: firstPartyTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		token:    installationToken,
		eligible: eligible,
		queue:    make(chan *logspb.LogRecord, firstPartyQueueSize),
		stop:     make(chan struct{}),
		done:     make(chan struct{}),
		delivery: newFirstPartyDeliveryStats(),
	}
	go e.run()
	return e
}

func (e *FirstPartyExporter) eligibleNow() bool {
	return e != nil && e.eligible != nil && e.eligible()
}

func (e *FirstPartyExporter) dropQueued() int {
	dropped := 0
	for {
		select {
		case <-e.queue:
			dropped++
		default:
			return dropped
		}
	}
}

// DeliveryStatus returns only bounded process-local delivery metadata.
func (e *FirstPartyExporter) DeliveryStatus() FirstPartyDeliveryStatus {
	if e == nil {
		return FirstPartyDeliveryStatus{LastResult: "unavailable"}
	}
	return e.delivery.snapshot(len(e.queue))
}

// TraceRef carries the trace IDs the daemon resolved for a record's session.
// The zero value means unknown and sends nothing. Values are UUID strings the
// session resolver minted; anything else is dropped attribute by attribute,
// and a parent run ships only with its own run.
type TraceRef struct {
	SessionID        string
	AgentRunID       string
	ParentAgentRunID string
}

// firstPartyUUIDShape matches the UUID strings the resolver mints. Any other
// shape is not a trace ID and never ships.
var firstPartyUUIDShape = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// appendTraceAttributes appends the allowlisted trace attributes for trace.
// The zero value appends nothing.
func appendTraceAttributes(attrs []*commonpb.KeyValue, trace TraceRef) []*commonpb.KeyValue {
	if firstPartyUUIDShape.MatchString(trace.SessionID) {
		attrs = append(attrs, stringKeyValue("kei.trace_session.id", trace.SessionID))
	}
	if firstPartyUUIDShape.MatchString(trace.AgentRunID) {
		attrs = append(attrs, stringKeyValue("kei.agent_run.id", trace.AgentRunID))
		if firstPartyUUIDShape.MatchString(trace.ParentAgentRunID) {
			attrs = append(attrs, stringKeyValue("kei.agent_run.parent_id", trace.ParentAgentRunID))
		}
	}
	return attrs
}

// RecordToolOutcomeLog accepts only bounded first-party harness completion
// callbacks. Codex exposes success-only callbacks; OpenCode's after callback
// has no result signal and is recorded as unknown. Pi reports only its
// observed tool-completion outcome. Missing callbacks never imply failure,
// and duration is omitted because these producers provide no trusted measurement.
// trace carries the trace IDs the daemon resolved for the record's session;
// the zero value sends no trace attributes.
func (e *FirstPartyExporter) RecordToolOutcomeLog(event ToolOutcome, trace TraceRef) bool {
	if e == nil {
		return false
	}
	if !validFirstPartyOutcome(event) || !firstPartyToolName.MatchString(event.ToolName) || !event.valid() {
		e.delivery.eventDropped("invalid_event")
		return false
	}
	if !e.eligibleNow() {
		e.delivery.eventDropped("ineligible")
		return false
	}
	harnessName := string(event.Harness)
	record := &logspb.LogRecord{
		TimeUnixNano:   uint64(time.Now().UnixNano()),
		SeverityNumber: logspb.SeverityNumber_SEVERITY_NUMBER_INFO, SeverityText: "INFO",
		Body:       stringValue(harnessName + ".tool_execution_end"),
		Attributes: []*commonpb.KeyValue{stringKeyValue("event.name", "tool_execution_end"), stringKeyValue("kei.harness.name", harnessName), stringKeyValue("kei.tool.name", event.ToolName), stringKeyValue("operation.outcome", string(event.Outcome))},
	}
	if event.Outcome == OutcomeError {
		record.SeverityNumber = logspb.SeverityNumber_SEVERITY_NUMBER_ERROR
		record.SeverityText = "ERROR"
		record.Attributes = append(record.Attributes, stringKeyValue("error.category", "tool_execution"), stringKeyValue("error.code", string(event.ErrorCode)))
	}
	record.Attributes = appendTraceAttributes(record.Attributes, trace)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		e.delivery.eventDropped("closed")
		return false
	}
	enqueuedAt := time.Now().UTC()
	select {
	case e.queue <- record:
		e.delivery.eventQueuedAt(enqueuedAt)
		return true
	default:
		e.delivery.eventDropped("queue_full")
		return false
	}
}

func validFirstPartyOutcome(event ToolOutcome) bool {
	switch event.Harness {
	case HarnessClaudeCode:
		return event.Outcome == OutcomeSuccess || event.Outcome == OutcomeError
	case HarnessCodex:
		return event.Outcome == OutcomeSuccess
	case HarnessOpenCode:
		switch event.Outcome {
		case OutcomeSuccess:
			return event.ErrorCode == ""
		case OutcomeError:
			return event.ErrorCode == ErrorExecutionFailed
		default:
			return event.Outcome == OutcomeUnknown && event.ErrorCode == ""
		}
	case HarnessPi:
		if event.Outcome == OutcomeError {
			return event.ErrorCode == ErrorExecutionFailed
		}
		return (event.Outcome == OutcomeSuccess || event.Outcome == OutcomeUnknown) && event.ErrorCode == ""
	default:
		return false
	}
}

func (e *FirstPartyExporter) run() {
	defer close(e.done)
	for {
		select {
		case <-e.stop:
			e.mu.Lock()
			ctx := e.shutdownCtx
			e.mu.Unlock()
			e.drain(ctx)
			return
		case record := <-e.queue:
			e.mu.Lock()
			closed, shutdownCtx := e.closed, e.shutdownCtx
			e.mu.Unlock()
			if closed {
				e.sendBatch(shutdownCtx, record)
				e.drain(shutdownCtx)
				return
			}
			e.sendBatch(context.Background(), record)
		}
	}
}

func (e *FirstPartyExporter) drain(ctx context.Context) {
	for ctx.Err() == nil {
		select {
		case record := <-e.queue:
			e.sendBatch(ctx, record)
		default:
			return
		}
	}
}

func (e *FirstPartyExporter) sendBatch(ctx context.Context, first *logspb.LogRecord) {
	if !e.eligibleNow() {
		e.delivery.batchDropped(1+e.dropQueued(), "ineligible")
		return
	}
	batch := []*logspb.LogRecord{first}
	for len(batch) < firstPartyBatchSize {
		select {
		case record := <-e.queue:
			batch = append(batch, record)
		default:
			goto send
		}
	}
send:
	// Pre-send allowlist gate (docs/contracts/diagnostics_allowlist.json): a
	// record whose event name is not allowlisted is dropped whole and counted
	// under "not_allowlisted"; non-allowlisted attribute keys and email-shaped
	// attribute values are dropped from the records that do ship.
	records := make([]*logspb.LogRecord, 0, len(batch))
	notAllowlisted := 0
	for _, record := range batch {
		if gated := allowlistFirstPartyRecord(record); gated != nil {
			records = append(records, gated)
		} else {
			notAllowlisted++
		}
	}
	if notAllowlisted > 0 {
		e.delivery.batchDropped(notAllowlisted, "not_allowlisted")
	}
	if len(records) == 0 {
		return
	}
	request := &collectlogs.ExportLogsServiceRequest{ResourceLogs: []*logspb.ResourceLogs{{
		Resource:  &resourcepb.Resource{Attributes: allowlistFirstPartyResource([]*commonpb.KeyValue{stringKeyValue("service.name", "kei-connector-runtime"), stringKeyValue("service.namespace", "kei")})},
		ScopeLogs: []*logspb.ScopeLogs{{Scope: &commonpb.InstrumentationScope{Name: logScopeName}, LogRecords: records}},
	}}}
	body, err := (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(request)
	if err != nil {
		e.delivery.failed(len(records), "encode_error", 0)
		return
	}
	// A single batch has a total 500ms budget, including at most two attempts.
	ctx, cancel := context.WithTimeout(ctx, firstPartyTimeout)
	defer cancel()
	lastResult, lastStatus := "transport_error", 0
	for attempt := 0; attempt < 2 && ctx.Err() == nil && e.eligibleNow(); attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, firstPartyURL, bytes.NewReader(body))
		if err != nil {
			lastResult = "request_error"
			break
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+e.token)
		e.delivery.attempt()
		response, err := e.client.Do(req)
		if err != nil {
			lastResult = "transport_error"
			lastStatus = 0
			continue
		}
		// Bound response handling and never surface response content or raw errors.
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		_ = response.Body.Close()
		lastStatus = response.StatusCode
		if response.StatusCode >= 200 && response.StatusCode < 300 {
			e.delivery.accepted(len(records), response.StatusCode)
			return
		}
		lastResult = "http_error"
		if response.StatusCode != http.StatusTooManyRequests && response.StatusCode < 500 {
			break
		}
	}
	e.delivery.failed(len(records), lastResult, lastStatus)
}

// Shutdown bounds best-effort draining; errors never affect required audit.
func (e *FirstPartyExporter) Shutdown(ctx context.Context) {
	if e == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, firstPartyTimeout)
	defer cancel()
	e.once.Do(func() {
		e.mu.Lock()
		e.closed = true
		e.shutdownCtx = ctx
		e.mu.Unlock()
		close(e.stop)
	})
	select {
	case <-e.done:
	case <-ctx.Done():
	}
}
