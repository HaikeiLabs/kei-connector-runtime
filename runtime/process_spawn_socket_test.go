package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type activeProcessParent struct {
	parent diagnostics.ProcessParentRef
	active bool
}

func (*activeProcessParent) RecordPiRunLifecycle(diagnostics.PiRunEvent) bool { return true }
func (r *activeProcessParent) ResolveProcessParent(sessionID, runID string) (diagnostics.ProcessParentRef, bool) {
	return r.parent, r.active && sessionID == r.parent.TraceSessionID && runID == r.parent.AgentRunID
}

func processSpawnSocketRig(parent diagnostics.ProcessParentRef) (*LocalPDP, *activeProcessParent, http.Handler) {
	resolver := &activeProcessParent{parent: parent, active: true}
	l := NewLocalPDP(nil, nil)
	l.SetPiRunLifecycleRecorder(resolver)
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	return l, resolver, h
}

func processSpawnRequest(h http.Handler, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Kei-Session", "local-session")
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
