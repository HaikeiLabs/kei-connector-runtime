package diagnostics

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	collecttrace "go.opentelemetry.io/proto/otlp/collector/trace/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	resourcepb "go.opentelemetry.io/proto/otlp/resource/v1"
	tracepb "go.opentelemetry.io/proto/otlp/trace/v1"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	PiRunLifecycleSchema   = "kei.first-party-run-lifecycle/v1"
	PiRunLifecyclePath     = "/v1/diagnostics/run-lifecycle"
	piRunLifecycleMaxBytes = 512
	piRunPairLimit         = 256
	piRunPairTTL           = 10 * time.Minute
	piRunExportURL         = "https://runtime.haikeilabs.com/v1/traces"
)

var piRunUUIDv7 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

type PiRunEvent struct {
	Schema         string `json:"schema"`
	Harness        string `json:"harness"`
	Event          string `json:"event"`
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
	ObservedAt     string `json:"observed_at"`
	Outcome        string `json:"outcome,omitempty"`
}

func (e PiRunEvent) Valid() bool {
	if e.Schema != PiRunLifecycleSchema || e.Harness != "pi" || (e.Event != "start" && e.Event != "end") || !piRunUUIDv7.MatchString(e.TraceSessionID) || !piRunUUIDv7.MatchString(e.AgentRunID) {
		return false
	}
	if e.Event == "start" && e.Outcome != "" {
		return false
	}
	if e.Event == "end" && e.Outcome != "" && e.Outcome != "success" && e.Outcome != "error" && e.Outcome != "unknown" {
		return false
	}
	t, err := time.Parse(time.RFC3339Nano, e.ObservedAt)
	return err == nil && t.Location() == time.UTC && !t.IsZero()
}

type PiRunLifecycleRecorder interface{ RecordPiRunLifecycle(PiRunEvent) bool }

type piRunPair struct {
	session, run string
	start, end   time.Time
	receivedAt   time.Time
	outcome      string
}

type PiRunSpanExporter struct {
	mu        sync.Mutex
	pairs     map[string]piRunPair
	seen      map[string]time.Time
	runScopes map[string]string
	client    *http.Client
	endpoint  string
	token     string
	eligible  func() bool
}

func NewPiRunSpanExporter(eligible func() bool, localOptOut, token string) *PiRunSpanExporter {
	if eligible == nil || strings.EqualFold(strings.TrimSpace(localOptOut), "true") || strings.TrimSpace(token) == "" || strings.ContainsAny(token, "\r\n") {
		return nil
	}
	return &PiRunSpanExporter{pairs: map[string]piRunPair{}, seen: map[string]time.Time{}, runScopes: map[string]string{}, client: &http.Client{Timeout: firstPartyTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, endpoint: piRunExportURL, token: token, eligible: eligible}
}

func (e *PiRunSpanExporter) RecordPiRunLifecycle(event PiRunEvent) bool {
	if e == nil || !event.Valid() || !e.eligible() {
		return false
	}
	t, _ := time.Parse(time.RFC3339Nano, event.ObservedAt)
	key := event.TraceSessionID + "/" + event.AgentRunID
	e.mu.Lock()
	now := time.Now()
	for k, at := range e.seen {
		if now.Sub(at) > piRunPairTTL {
			delete(e.seen, k)
			for run, scope := range e.runScopes {
				if scope == k {
					delete(e.runScopes, run)
				}
			}
		}
	}
	for k, pair := range e.pairs {
		if now.Sub(pair.receivedAt) > piRunPairTTL {
			delete(e.pairs, k)
			if e.runScopes[pair.run] == k {
				delete(e.runScopes, pair.run)
			}
		}
	}
	if _, ok := e.seen[key]; ok {
		e.mu.Unlock()
		return false
	}
	// An agent_run_id may belong to only one trace session during the retention window.
	if scope, ok := e.runScopes[event.AgentRunID]; ok && scope != key {
		e.mu.Unlock()
		return false
	}
	p, exists := e.pairs[key]
	if event.Event == "start" {
		if exists || len(e.pairs) >= piRunPairLimit || len(e.runScopes) >= piRunPairLimit {
			e.mu.Unlock()
			return false
		}
		p = piRunPair{session: event.TraceSessionID, run: event.AgentRunID, start: t, receivedAt: now}
		e.pairs[key] = p
		e.runScopes[event.AgentRunID] = key
		e.mu.Unlock()
		return true
	}
	if !exists || !p.start.Before(t) || !e.eligible() {
		e.mu.Unlock()
		return false
	}
	p.end = t
	p.outcome = event.Outcome
	delete(e.pairs, key)
	e.seen[key] = now
	e.mu.Unlock()
	return e.export(p)
}

func (e *PiRunSpanExporter) export(p piRunPair) bool {
	if !e.eligible() {
		return false
	}
	var traceID [16]byte
	var spanID [8]byte
	if err := randomNonZero(traceID[:]); err != nil {
		return false
	}
	if err := randomNonZero(spanID[:]); err != nil {
		return false
	}
	status := &tracepb.Status{}
	if p.outcome == "success" {
		status.Code = tracepb.Status_STATUS_CODE_OK
	}
	if p.outcome == "error" {
		status.Code = tracepb.Status_STATUS_CODE_ERROR
	}
	span := &tracepb.Span{TraceId: traceID[:], SpanId: spanID[:], Name: "agent.run", Kind: tracepb.Span_SPAN_KIND_INTERNAL, StartTimeUnixNano: uint64(p.start.UnixNano()), EndTimeUnixNano: uint64(p.end.UnixNano()), Status: status, Attributes: []*commonpb.KeyValue{stringKeyValue("kei.trace_session.id", p.session), stringKeyValue("kei.agent_run.id", p.run)}}
	request := &collecttrace.ExportTraceServiceRequest{ResourceSpans: []*tracepb.ResourceSpans{{Resource: &resourcepb.Resource{Attributes: []*commonpb.KeyValue{stringKeyValue("service.name", "kei-connector-runtime"), stringKeyValue("service.namespace", "kei")}}, ScopeSpans: []*tracepb.ScopeSpans{{Scope: &commonpb.InstrumentationScope{Name: "kei-connector-runtime/traces"}, Spans: []*tracepb.Span{span}}}}}}
	body, err := (protojson.MarshalOptions{UseEnumNumbers: true}).Marshal(request)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), firstPartyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+e.token)
	resp, err := e.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func randomNonZero(dst []byte) error {
	for attempts := 0; attempts < 4; attempts++ {
		if _, err := rand.Read(dst); err != nil {
			return err
		}
		zero := true
		for _, b := range dst {
			if b != 0 {
				zero = false
				break
			}
		}
		if !zero {
			return nil
		}
	}
	return context.DeadlineExceeded
}

func hasDuplicateJSONKeys(body []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(body))
	var value func() (bool, error)
	value = func() (bool, error) {
		token, err := decoder.Token()
		if err != nil {
			return false, err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return false, nil
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return false, err
				}
				key, ok := keyToken.(string)
				if !ok || keys[key] {
					return true, nil
				}
				keys[key] = true
				duplicate, err := value()
				if err != nil || duplicate {
					return duplicate, err
				}
			}
			_, err = decoder.Token()
			return false, err
		case '[':
			for decoder.More() {
				duplicate, err := value()
				if err != nil || duplicate {
					return duplicate, err
				}
			}
			_, err = decoder.Token()
			return false, err
		default:
			return false, nil
		}
	}
	duplicate, err := value()
	if err != nil || duplicate {
		return true
	}
	_, err = decoder.Token()
	return err != io.EOF
}

func DecodePiRunEvent(body []byte) (PiRunEvent, bool) {
	if len(body) > piRunLifecycleMaxBytes || hasDuplicateJSONKeys(body) {
		return PiRunEvent{}, false
	}
	var event PiRunEvent
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&event) != nil || decoder.Decode(new(any)) != io.EOF || !event.Valid() {
		return PiRunEvent{}, false
	}
	return event, true
}
