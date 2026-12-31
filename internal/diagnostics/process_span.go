package diagnostics

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
)

const (
	ProcessSpanStartPath = "/v1/process-spans:start"
	ProcessSpanEndPath   = "/v1/process-spans:end"
)

// StartProcessSpan allocates the child run and span identities inside the runtime.
func (e *PiRunSpanExporter) StartProcessSpan(parent ProcessParentRef, harness string) (ProcessParentRef, bool) {
	if e == nil || (harness != "claude-code" && harness != "codex" && harness != "opencode") || parent.TraceID == "" || parent.SpanID == "" {
		return ProcessParentRef{}, false
	}
	runID, err := uuid.NewV7()
	if err != nil {
		return ProcessParentRef{}, false
	}
	var raw [8]byte
	if _, err = rand.Read(raw[:]); err != nil {
		return ProcessParentRef{}, false
	}
	spanID := hex.EncodeToString(raw[:])
	if spanID == "0000000000000000" {
		spanID = "0000000000000001"
	}
	child := ProcessParentRef{TraceSessionID: parent.TraceSessionID, AgentRunID: runID.String(), TraceID: parent.TraceID, SpanID: spanID}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.processRuns == nil {
		e.processRuns = map[string]piRunPair{}
	}
	if len(e.processRuns) >= piRunPairLimit {
		return ProcessParentRef{}, false
	}
	e.processRuns[child.AgentRunID] = piRunPair{session: child.TraceSessionID, run: child.AgentRunID, traceID: child.TraceID, spanID: child.SpanID, start: time.Now().UTC(), receivedAt: time.Now().UTC(), parent: &parent, processHarness: harness}
	return child, true
}

// EndProcessSpan closes a runtime-owned process span with a bounded classification.
func (e *PiRunSpanExporter) EndProcessSpan(runID, exitClass string) bool {
	if e == nil || (exitClass != "normal" && exitClass != "nonzero" && exitClass != "signal" && exitClass != "launch_failure") {
		return false
	}
	e.mu.Lock()
	p, ok := e.processRuns[runID]
	if ok {
		delete(e.processRuns, runID)
		p.end = time.Now().UTC()
		p.processExitClass = exitClass
		p.outcome = "success"
		if exitClass != "normal" {
			p.outcome = "error"
		}
	}
	e.mu.Unlock()
	if !ok {
		return false
	}
	return e.export(p)
}

// ResolveProcessParent also recognizes active runtime-minted process runs for nesting.
func (e *PiRunSpanExporter) ResolveProcessRun(runID string) (ProcessParentRef, bool) {
	if e == nil {
		return ProcessParentRef{}, false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.processRuns[runID]
	if !ok {
		return ProcessParentRef{}, false
	}
	return ProcessParentRef{TraceSessionID: p.session, AgentRunID: p.run, TraceID: p.traceID, SpanID: p.spanID}, true
}
