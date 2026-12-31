package runtime

import (
	"encoding/json"
	"net/http"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
)

type processSpawnMintRequest struct {
	Schema         string `json:"schema"`
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
}

type processSpawnConsumeRequest struct {
	Schema string `json:"schema"`
	Handle string `json:"handle"`
}

const processSpawnSchema = "kei.process-spawn-context/v1"

func (l *LocalPDP) handleProcessSpanStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Schema  string `json:"schema"`
		Handle  string `json:"handle"`
		Harness string `json:"harness"`
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || decodeSocketJSONLimit(w, r, &req, 512) != nil || req.Schema != processSpawnSchema {
		writeRuntimeError(w, 400, "invalid_spawn_context", "invalid process spawn context")
		return
	}
	parent, ok := l.processSpawnHandles.Consume(req.Handle, session.FromRequest(r))
	if !ok {
		writeRuntimeError(w, 409, "unlinked", "process spawn context unavailable")
		return
	}
	resolver, rok := l.piRunLifecycle.(diagnostics.ProcessSpawnParentResolver)
	recorder, sok := l.piRunLifecycle.(interface {
		StartProcessSpan(diagnostics.ProcessParentRef, string) (diagnostics.ProcessParentRef, bool)
	})
	active, activeOK := diagnostics.ProcessParentRef{}, false
	if rok {
		active, activeOK = resolver.ResolveProcessParent(parent.TraceSessionID, parent.AgentRunID)
	}
	if !activeOK || active != parent || !sok || !l.FirstPartyDiagnosticsEnabled() {
		writeRuntimeError(w, 409, "unlinked", "active parent run unavailable")
		return
	}
	child, ok := recorder.StartProcessSpan(parent, req.Harness)
	if !ok {
		writeRuntimeError(w, 503, "unlinked", "process span unavailable")
		return
	}
	writeProcessSpawnJSON(w, map[string]string{"schema": processSpawnSchema, "trace_session_id": child.TraceSessionID, "agent_run_id": child.AgentRunID})
}

func (l *LocalPDP) handleProcessSpanEnd(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Schema     string `json:"schema"`
		AgentRunID string `json:"agent_run_id"`
		ExitClass  string `json:"exit_class"`
	}
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" || decodeSocketJSONLimit(w, r, &req, 512) != nil || req.Schema != processSpawnSchema {
		writeRuntimeError(w, 400, "invalid_spawn_context", "invalid process span event")
		return
	}
	recorder, ok := l.piRunLifecycle.(interface{ EndProcessSpan(string, string) bool })
	if !ok || !l.FirstPartyDiagnosticsEnabled() || !recorder.EndProcessSpan(req.AgentRunID, req.ExitClass) {
		writeRuntimeError(w, 409, "unlinked", "process span unavailable")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (l *LocalPDP) handleProcessSpawnMint(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_spawn_context", "invalid process spawn context")
		return
	}
	var request processSpawnMintRequest
	if err := decodeSocketJSONLimit(w, r, &request, 512); err != nil || request.Schema != processSpawnSchema {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_spawn_context", "invalid process spawn context")
		return
	}
	resolver, ok := l.piRunLifecycle.(diagnostics.ProcessSpawnParentResolver)
	if !ok || l.processSpawnHandles == nil {
		writeRuntimeError(w, http.StatusConflict, "unlinked", "active parent run unavailable")
		return
	}
	parent, ok := resolver.ResolveProcessParent(request.TraceSessionID, request.AgentRunID)
	if !ok {
		writeRuntimeError(w, http.StatusConflict, "unlinked", "active parent run unavailable")
		return
	}
	handle, ok := l.processSpawnHandles.Mint(parent, session.FromRequest(r))
	if !ok {
		writeRuntimeError(w, http.StatusServiceUnavailable, "unlinked", "process spawn context unavailable")
		return
	}
	writeProcessSpawnJSON(w, map[string]string{"schema": processSpawnSchema, "handle": handle})
}

func (l *LocalPDP) handleProcessSpawnConsume(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_spawn_context", "invalid process spawn context")
		return
	}
	var request processSpawnConsumeRequest
	if err := decodeSocketJSONLimit(w, r, &request, 512); err != nil || request.Schema != processSpawnSchema {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_spawn_context", "invalid process spawn context")
		return
	}
	parent, ok := l.processSpawnHandles.Consume(request.Handle, session.FromRequest(r))
	if !ok {
		writeRuntimeError(w, http.StatusConflict, "unlinked", "process spawn context is missing, invalid, expired, replayed, or mismatched")
		return
	}
	resolver, ok := l.piRunLifecycle.(diagnostics.ProcessSpawnParentResolver)
	if !ok {
		writeRuntimeError(w, http.StatusConflict, "unlinked", "active parent run unavailable")
		return
	}
	activeParent, ok := resolver.ResolveProcessParent(parent.TraceSessionID, parent.AgentRunID)
	if !ok || activeParent != parent {
		writeRuntimeError(w, http.StatusConflict, "unlinked", "active parent run unavailable")
		return
	}
	fresh, ok := l.processSpawnHandles.Mint(parent, session.FromRequest(r))
	if !ok {
		writeRuntimeError(w, http.StatusServiceUnavailable, "unlinked", "process spawn context unavailable")
		return
	}
	writeProcessSpawnJSON(w, map[string]any{"schema": processSpawnSchema, "handle": fresh, "parent": parent})
}

func writeProcessSpawnJSON(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(value)
}
