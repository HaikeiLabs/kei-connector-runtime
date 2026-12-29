package diagnostics

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	PiRunLifecycleSchema   = "kei.first-party-run-lifecycle/v1"
	PiRunLifecyclePath     = "/v1/diagnostics/run-lifecycle"
	piRunLifecycleMaxBytes = 512
	piRunPairLimit         = 256
	piRunPairTTL           = 7 * 24 * time.Hour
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

type otlpStringValue struct {
	StringValue string `json:"stringValue"`
}
type otlpKeyValue struct {
	Key   string          `json:"key"`
	Value otlpStringValue `json:"value"`
}
type otlpTraceSpan struct {
	TraceID           string         `json:"traceId"`
	SpanID            string         `json:"spanId"`
	Name              string         `json:"name"`
	Kind              int            `json:"kind"`
	StartTimeUnixNano string         `json:"startTimeUnixNano"`
	EndTimeUnixNano   string         `json:"endTimeUnixNano"`
	Attributes        []otlpKeyValue `json:"attributes,omitempty"`
	Status            struct {
		Code int `json:"code"`
	} `json:"status"`
}
type otlpTraceScopeSpans struct {
	Scope struct {
		Name string `json:"name"`
	} `json:"scope"`
	Spans []otlpTraceSpan `json:"spans"`
}
type otlpTraceResourceSpans struct {
	Resource struct {
		Attributes []otlpKeyValue `json:"attributes"`
	} `json:"resource"`
	ScopeSpans []otlpTraceScopeSpans `json:"scopeSpans"`
}
type otlpTraceRequest struct {
	ResourceSpans []otlpTraceResourceSpans `json:"resourceSpans"`
}

func otlpKV(key, value string) otlpKeyValue {
	return otlpKeyValue{Key: key, Value: otlpStringValue{StringValue: value}}
}

type PiRunSpanExporter struct {
	mu                     sync.Mutex
	pairs                  map[string]piRunPair
	seen                   map[string]time.Time
	runScopes              map[string]string
	expiredUnmatchedStarts uint64
	client                 *http.Client
	endpoint               string
	token                  string
	eligible               func() bool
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
			e.expiredUnmatchedStarts++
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

// ExpiredUnmatchedStarts reports the process-local cumulative number of pending
// Pi starts discarded after the seven-day pairing window. It exposes no event
// identifiers or content and resets when the exporter process restarts.
func (e *PiRunSpanExporter) ExpiredUnmatchedStarts() uint64 {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.expiredUnmatchedStarts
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
	statusCode := 0 // UNSET; unknown or missing outcome is not success.
	if p.outcome == "success" {
		statusCode = 1
	}
	if p.outcome == "error" {
		statusCode = 2
	}
	span := otlpTraceSpan{TraceID: hex.EncodeToString(traceID[:]), SpanID: hex.EncodeToString(spanID[:]), Name: "agent.run", Kind: 1, StartTimeUnixNano: strconv.FormatInt(p.start.UnixNano(), 10), EndTimeUnixNano: strconv.FormatInt(p.end.UnixNano(), 10), Attributes: []otlpKeyValue{otlpKV("kei.trace_session.id", p.session), otlpKV("kei.agent_run.id", p.run)}}
	span.Status.Code = statusCode
	var request otlpTraceRequest
	request.ResourceSpans = append(request.ResourceSpans, otlpTraceResourceSpans{})
	rs := &request.ResourceSpans[0]
	rs.Resource.Attributes = []otlpKeyValue{otlpKV("service.name", "kei-connector-runtime"), otlpKV("service.namespace", "kei")}
	rs.ScopeSpans = append(rs.ScopeSpans, otlpTraceScopeSpans{})
	rs.ScopeSpans[0].Scope.Name = "kei-connector-runtime/traces"
	rs.ScopeSpans[0].Spans = []otlpTraceSpan{span}
	body, err := json.Marshal(request)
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
