package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type activeProcessParent struct {
	parent diagnostics.ProcessParentRef
	active bool
	events []diagnostics.PiRunEvent
}

func (r *activeProcessParent) RecordPiRunLifecycle(event diagnostics.PiRunEvent) bool {
	r.events = append(r.events, event)
	return true
}
func (r *activeProcessParent) ResolveProcessParent(sessionID, runID string) (diagnostics.ProcessParentRef, bool) {
	return r.parent, r.active && sessionID == r.parent.TraceSessionID && runID == r.parent.AgentRunID
}
func (r *activeProcessParent) StartProcessSpan(parent diagnostics.ProcessParentRef, _ string) (diagnostics.ProcessParentRef, bool) {
	if !r.active || parent != r.parent {
		return diagnostics.ProcessParentRef{}, false
	}
	child := parent
	child.AgentRunID = "child-run"
	child.SpanID = "child-span"
	return child, true
}
func (r *activeProcessParent) EndProcessSpan(runID, exitClass string) bool {
	return runID == "child-run" && exitClass == "normal"
}

func processSpawnSocketRig(parent diagnostics.ProcessParentRef) (*LocalPDP, *activeProcessParent, http.Handler) {
	resolver := &activeProcessParent{parent: parent, active: true}
	l := NewLocalPDP(nil, nil)
	l.SetPiRunLifecycleRecorder(resolver)
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	return l, resolver, h
}

func processSpawnRequest(h http.Handler, path, body string) *httptest.ResponseRecorder {
	return processSpawnRequestForSession(h, path, body, "local-session")
}

func processSpawnRequestForSession(h http.Handler, path, body, sessionID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if sessionID != "" {
		req.Header.Set("X-Kei-Session", sessionID)
	}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, req)
	return response
}

func processSpawnMint(h http.Handler, sessionID, runID string) *httptest.ResponseRecorder {
	body := `{"schema":"kei.process-spawn-context/v1","trace_session_id":"` + sessionID + `","agent_run_id":"` + runID + `"}`
	return processSpawnRequest(h, diagnostics.ProcessSpawnMintPath, body)
}

func processSpawnConsume(h http.Handler, handle string) *httptest.ResponseRecorder {
	return processSpawnRequest(h, diagnostics.ProcessSpawnConsumePath, `{"schema":"kei.process-spawn-context/v1","handle":"`+handle+`"}`)
}

func processSpawnHandle(t *testing.T, response *httptest.ResponseRecorder) string {
	t.Helper()
	var result struct {
		Handle string `json:"handle"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || result.Handle == "" {
		t.Fatalf("invalid spawn response: err=%v body=%q", err, response.Body.String())
	}
	return result.Handle
}

func TestPiRunLifecycleConsumesAndRevalidatesSpawnHandle(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70", AgentRunID: "0193f6a2-7c21-7d10-8a11-2b3c4d5e6f70", TraceID: "runtime-trace", SpanID: "runtime-span"}
	l, resolver, _ := processSpawnSocketRig(parent)
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	minted, ok := l.processSpawnHandles.Mint(parent, "local-session")
	if !ok {
		t.Fatal("mint failed")
	}
	body := `{"schema":"kei.first-party-run-lifecycle/v1","harness":"pi","event":"start","trace_session_id":"0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70","agent_run_id":"0193f6a2-7c21-7d10-8a11-2b3c4d5e6f70","observed_at":"2026-12-17T12:00:00Z","process_spawn_handle":"` + minted + `"}`
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	response := processSpawnRequest(h, diagnostics.PiRunLifecyclePath, body)
	if response.Code != http.StatusNoContent || len(resolver.events) != 1 || resolver.events[0].Parent == nil || *resolver.events[0].Parent != parent {
		t.Fatalf("valid child context not attached: status=%d events=%+v", response.Code, resolver.events)
	}
	if strings.Contains(response.Body.String(), minted) {
		t.Fatal("handle leaked in response")
	}
}

func TestPiRunLifecycleInvalidOrMismatchedHandleStaysUnlinked(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70", AgentRunID: "0193f6a2-7c21-7d10-8a11-2b3c4d5e6f70", TraceID: "runtime-trace", SpanID: "runtime-span"}
	l, resolver, _ := processSpawnSocketRig(parent)
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	valid, _ := l.processSpawnHandles.Mint(parent, "local-session")
	resolver.parent.SpanID = "changed-span"
	for _, token := range []string{"malformed", strings.Repeat("0", 64), valid, strings.Repeat("1", 64)} {
		body := `{"schema":"kei.first-party-run-lifecycle/v1","harness":"pi","event":"start","trace_session_id":"0193f6a2-7c20-7d10-8a11-2b3c4d5e6f70","agent_run_id":"0193f6a2-7c21-7d10-8a11-2b3c4d5e6f70","observed_at":"2026-12-17T12:00:00Z","process_spawn_handle":"` + token + `"}`
		if response := processSpawnRequest(h, diagnostics.PiRunLifecyclePath, body); response.Code != http.StatusNoContent {
			t.Fatalf("unlinked start status=%d body=%q", response.Code, response.Body.String())
		}
	}
	if len(resolver.events) != 4 {
		t.Fatalf("recorded starts=%d", len(resolver.events))
	}
	for i, event := range resolver.events {
		if event.Parent != nil || event.ProcessSpawnHandle != "" {
			t.Errorf("event %d retained invalid correlation material: %+v", i, event)
		}
	}
}

func TestProcessSpawnEndpointsAreTokenlessOnlyOnOwnerSocket(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	l, _, ownerSocket := processSpawnSocketRig(parent)
	requests := []struct {
		path string
		body string
	}{
		{diagnostics.ProcessSpawnMintPath, `{"schema":"kei.process-spawn-context/v1","trace_session_id":"trace-session","agent_run_id":"run-a"}`},
		{diagnostics.ProcessSpawnConsumePath, `{"schema":"kei.process-spawn-context/v1","handle":"invalid"}`},
		{diagnostics.ProcessSpanStartPath, `{"schema":"kei.process-spawn-context/v1","handle":"invalid","harness":"codex"}`},
		{diagnostics.ProcessSpanEndPath, `{"schema":"kei.process-spawn-context/v1","agent_run_id":"invalid","exit_class":"normal"}`},
	}
	for _, request := range requests {
		if response := processSpawnRequest(ownerSocket, request.path, request.body); response.Code == http.StatusUnauthorized {
			t.Errorf("owner-only Unix socket route %s required a bearer token", request.path)
		}
	}

	tcpHandler := l.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return false })
	for _, request := range requests {
		if response := processSpawnRequest(tcpHandler, request.path, request.body); response.Code != http.StatusNotFound {
			t.Errorf("non-owner route %s status=%d, want route unavailable (404)", request.path, response.Code)
		}
	}
}

func TestProcessSpawnEndpointsSupportTokenlessDefaultSession(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	l, _, ownerSocket := processSpawnSocketRig(parent)
	l.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true, DiagnosticsPolicyFetchedAt: time.Now().UTC()})

	mintBody := `{"schema":"kei.process-spawn-context/v1","trace_session_id":"trace-session","agent_run_id":"run-a"}`
	minted := processSpawnRequestForSession(ownerSocket, diagnostics.ProcessSpawnMintPath, mintBody, "")
	if minted.Code != http.StatusOK {
		t.Fatalf("default-session mint status=%d body=%q", minted.Code, minted.Body.String())
	}
	handle := processSpawnHandle(t, minted)
	startBody := `{"schema":"kei.process-spawn-context/v1","handle":"` + handle + `","harness":"codex"}`
	started := processSpawnRequestForSession(ownerSocket, diagnostics.ProcessSpanStartPath, startBody, "")
	if started.Code != http.StatusOK || !strings.Contains(started.Body.String(), `"agent_run_id":"child-run"`) {
		t.Fatalf("default-session start status=%d body=%q", started.Code, started.Body.String())
	}
	endBody := `{"schema":"kei.process-spawn-context/v1","agent_run_id":"child-run","exit_class":"normal"}`
	if ended := processSpawnRequestForSession(ownerSocket, diagnostics.ProcessSpanEndPath, endBody, ""); ended.Code != http.StatusNoContent {
		t.Fatalf("default-session end status=%d body=%q", ended.Code, ended.Body.String())
	}
	if replay := processSpawnRequestForSession(ownerSocket, diagnostics.ProcessSpawnConsumePath, `{"schema":"kei.process-spawn-context/v1","handle":"`+handle+`"}`, ""); replay.Code != http.StatusConflict {
		t.Fatalf("default-session replay status=%d", replay.Code)
	}
}

func TestProcessSpawnSocketMintConsumeAndReplay(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	_, _, h := processSpawnSocketRig(parent)
	response := processSpawnMint(h, parent.TraceSessionID, parent.AgentRunID)
	if response.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%q", response.Code, response.Body.String())
	}
	token := processSpawnHandle(t, response)
	response = processSpawnConsume(h, token)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"runtime-span"`) {
		t.Fatalf("consume status=%d body=%q", response.Code, response.Body.String())
	}
	if response = processSpawnConsume(h, token); response.Code != http.StatusConflict {
		t.Fatalf("replay status=%d body=%q", response.Code, response.Body.String())
	}
	if response = processSpawnMint(h, parent.TraceSessionID, "inactive"); response.Code != http.StatusConflict {
		t.Fatalf("inactive parent status=%d", response.Code)
	}
}

func TestProcessSpawnSocketParentEndBurnsHandleWithoutRenewal(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	_, resolver, h := processSpawnSocketRig(parent)
	minted := processSpawnMint(h, parent.TraceSessionID, parent.AgentRunID)
	if minted.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%q", minted.Code, minted.Body.String())
	}
	token := processSpawnHandle(t, minted)
	resolver.active = false
	if response := processSpawnConsume(h, token); response.Code != http.StatusConflict || strings.Contains(response.Body.String(), `"handle"`) {
		t.Fatalf("ended-parent consume status=%d body=%q", response.Code, response.Body.String())
	}
	resolver.active = true
	if response := processSpawnConsume(h, token); response.Code != http.StatusConflict {
		t.Fatalf("failed renewal did not burn token: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestProcessSpawnSocketRequiresExactActiveSpanForRenewal(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	_, resolver, h := processSpawnSocketRig(parent)
	minted := processSpawnMint(h, parent.TraceSessionID, parent.AgentRunID)
	token := processSpawnHandle(t, minted)
	resolver.parent.SpanID = "changed-span"
	if response := processSpawnConsume(h, token); response.Code != http.StatusConflict {
		t.Fatalf("mismatched active span status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestProcessSpawnSocketActiveNestedRenewal(t *testing.T) {
	parent := diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}
	_, _, h := processSpawnSocketRig(parent)
	minted := processSpawnMint(h, parent.TraceSessionID, parent.AgentRunID)
	first := processSpawnHandle(t, minted)
	child := processSpawnConsume(h, first)
	if child.Code != http.StatusOK {
		t.Fatalf("first consume status=%d body=%q", child.Code, child.Body.String())
	}
	nested := processSpawnHandle(t, child)
	if nested == first {
		t.Fatal("nested launch reused consumed handle")
	}
	grandchild := processSpawnConsume(h, nested)
	if grandchild.Code != http.StatusOK || processSpawnHandle(t, grandchild) == nested {
		t.Fatalf("active nested renewal status=%d body=%q", grandchild.Code, grandchild.Body.String())
	}
}
