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

func (r activeProcessParent) RecordPiRunLifecycle(diagnostics.PiRunEvent) bool { return true }
func (r activeProcessParent) ResolveProcessParent(sessionID, runID string) (diagnostics.ProcessParentRef, bool) {
	return r.parent, r.active && sessionID == r.parent.TraceSessionID && runID == r.parent.AgentRunID
}

func TestProcessSpawnSocketMintConsumeAndReplay(t *testing.T) {
	l := NewLocalPDP(nil, nil)
	l.SetPiRunLifecycleRecorder(activeProcessParent{parent: diagnostics.ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "runtime-trace", SpanID: "runtime-span"}, active: true})
	h := l.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	mint := func(sessionID, runID string) *httptest.ResponseRecorder {
		body := `{"schema":"kei.process-spawn-context/v1","trace_session_id":"` + sessionID + `","agent_run_id":"` + runID + `"}`
		req := httptest.NewRequest(http.MethodPost, diagnostics.ProcessSpawnMintPath, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Kei-Session", "local-session")
		response := httptest.NewRecorder()
		h.ServeHTTP(response, req)
		return response
	}
	response := mint("trace-session", "run-a")
	if response.Code != http.StatusOK {
		t.Fatalf("mint status=%d body=%q", response.Code, response.Body.String())
	}
	var minted struct {
		Handle string `json:"handle"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &minted); err != nil || minted.Handle == "" {
		t.Fatalf("mint response: %v %q", err, response.Body.String())
	}
	consume := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, diagnostics.ProcessSpawnConsumePath, strings.NewReader(`{"schema":"kei.process-spawn-context/v1","handle":"`+minted.Handle+`"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Kei-Session", "local-session")
		result := httptest.NewRecorder()
		h.ServeHTTP(result, req)
		return result
	}
	response = consume()
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"runtime-span"`) {
		t.Fatalf("consume status=%d body=%q", response.Code, response.Body.String())
	}
	if response = consume(); response.Code != http.StatusConflict {
		t.Fatalf("replay status=%d body=%q", response.Code, response.Body.String())
	}
	if response = mint("trace-session", "inactive"); response.Code != http.StatusConflict {
		t.Fatalf("inactive parent status=%d", response.Code)
	}
}
