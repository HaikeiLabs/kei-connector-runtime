package diagnostics

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
)

const (
	FirstPartyToolOutcomeSchema = "kei.first-party-tool-outcome/v1"
	FirstPartyToolOutcomePath   = "/v1/diagnostics/tool-outcome"
	firstPartySocketTimeout     = 100 * time.Millisecond
)

// FirstPartyToolOutcomeRecorder accepts only the bounded first-party
// completion projection. Implementations must not expose errors to hooks.
// The trace argument is the daemon-resolved TraceRef; hook-side
// implementations ignore it and pass the zero value.
type FirstPartyToolOutcomeRecorder interface {
	RecordToolOutcomeLog(ToolOutcome, TraceRef) bool
}

// PiRunTraceResolver confirms that a supplied Pi run reference is currently
// paired by the lifecycle recorder before attaching it to a tool outcome log.
type PiRunTraceResolver interface {
	ResolveActivePiRun(traceSessionID, agentRunID string) (TraceRef, bool)
}

// FirstPartyToolOutcomeRequest is the complete local-socket wire contract.
// It deliberately has no fields for identity, arguments, results, paths, or
// policy decisions.
type FirstPartyToolOutcomeRequest struct {
	Schema         string    `json:"schema"`
	Harness        Harness   `json:"harness"`
	ToolName       string    `json:"tool_name"`
	Outcome        Outcome   `json:"outcome"`
	ErrorCode      ErrorCode `json:"error_code,omitempty"`
	TraceSessionID string    `json:"trace_session_id,omitempty"`
	AgentRunID     string    `json:"agent_run_id,omitempty"`
}

func NewFirstPartyToolOutcomeRequest(event ToolOutcome) (FirstPartyToolOutcomeRequest, bool) {
	if !validFirstPartyOutcome(event) || !firstPartyToolName.MatchString(event.ToolName) || !event.valid() {
		return FirstPartyToolOutcomeRequest{}, false
	}
	return FirstPartyToolOutcomeRequest{Schema: FirstPartyToolOutcomeSchema, Harness: event.Harness, ToolName: event.ToolName, Outcome: event.Outcome, ErrorCode: event.ErrorCode}, true
}

func (r FirstPartyToolOutcomeRequest) ToolOutcome() (ToolOutcome, bool) {
	if r.Schema != FirstPartyToolOutcomeSchema || (r.TraceSessionID == "") != (r.AgentRunID == "") || (r.TraceSessionID != "" && (!piRunUUIDv7.MatchString(r.TraceSessionID) || !piRunUUIDv7.MatchString(r.AgentRunID))) {
		return ToolOutcome{}, false
	}
	event := ToolOutcome{Harness: r.Harness, ToolName: r.ToolName, Outcome: r.Outcome, ErrorCode: r.ErrorCode}
	if !validFirstPartyOutcome(event) || !firstPartyToolName.MatchString(event.ToolName) || !event.valid() {
		return ToolOutcome{}, false
	}
	return event, true
}

func (r FirstPartyToolOutcomeRequest) TraceReference() TraceRef {
	if r.TraceSessionID == "" || r.AgentRunID == "" {
		return TraceRef{}
	}
	return TraceRef{SessionID: r.TraceSessionID, AgentRunID: r.AgentRunID}
}

// FirstPartySocketReporter sends one content-free event to the local runtime
// daemon. The only transport is the configured Unix socket; no bearer token or
// runtime configuration is read by this client.
type FirstPartySocketReporter struct {
	client *http.Client
}

func NewFirstPartySocketReporter(socketPath string) *FirstPartySocketReporter {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" {
		return nil
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: firstPartySocketTimeout}).DialContext(ctx, "unix", socketPath)
	}}
	return &FirstPartySocketReporter{client: &http.Client{
		Timeout:       firstPartySocketTimeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (r *FirstPartySocketReporter) RecordToolOutcomeLog(event ToolOutcome, trace TraceRef) bool {
	if r == nil || r.client == nil {
		return false
	}
	defer r.client.CloseIdleConnections()
	payload, ok := NewFirstPartyToolOutcomeRequest(event)
	if !ok {
		return false
	}
	body, err := json.Marshal(payload)
	if err != nil || len(body) > 512 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), firstPartySocketTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://kei"+FirstPartyToolOutcomePath, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	// The session reference is how the daemon resolves the trace IDs for this
	// record (single-writer resolver, read-only lookup). The hook only ever
	// has the session id it was launched with; trace stays daemon-owned.
	if sessionID := strings.TrimSpace(os.Getenv("KEI_SESSION_ID")); sessionID != "" {
		req.Header.Set(session.Header, sessionID)
	}
	response, err := r.client.Do(req)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode == http.StatusNoContent
}
