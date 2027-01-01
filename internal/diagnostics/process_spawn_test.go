package diagnostics

import (
	"sync"
	"testing"
	"time"
)

func TestProcessSpawnHandlesValidNestedAndSiblingLaunches(t *testing.T) {
	h := NewProcessSpawnHandles()
	parent := ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "trace-id", SpanID: "span-a"}
	first, ok := h.Mint(parent, "session-a")
	if !ok {
		t.Fatal("mint first child context")
	}
	got, ok := h.Consume(first, "session-a")
	if !ok || got != parent {
		t.Fatalf("consume parent = %+v, %v", got, ok)
	}
	nested, ok := h.Mint(got, "session-a")
	if !ok {
		t.Fatal("mint nested child context")
	}
	if nested == first {
		t.Fatal("nested context reused consumed handle")
	}
	if _, ok := h.Consume(nested, "session-a"); !ok {
		t.Fatal("consume nested context")
	}
	sibling, ok := h.Mint(parent, "session-a")
	if !ok || sibling == first {
		t.Fatal("sibling did not receive fresh context")
	}
	if _, ok := h.Consume(sibling, "session-a"); !ok {
		t.Fatal("consume sibling context")
	}
}

func TestProcessSpawnHandlesRejectReplayExpiryAndSessionMismatch(t *testing.T) {
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	h := NewProcessSpawnHandles()
	h.now = func() time.Time { return now }
	parent := ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "trace-id", SpanID: "span-a"}
	token, ok := h.Mint(parent, "session-a")
	if !ok {
		t.Fatal("mint")
	}
	if _, ok := h.Consume(token, "session-b"); ok {
		t.Fatal("accepted mismatched session")
	}
	if _, ok := h.Consume(token, "session-a"); ok {
		t.Fatal("mismatched handle was not burned")
	}
	token, ok = h.Mint(parent, "session-a")
	if !ok {
		t.Fatal("mint replay case")
	}
	if _, ok := h.Consume(token, "session-a"); !ok {
		t.Fatal("first consume")
	}
	if _, ok := h.Consume(token, "session-a"); ok {
		t.Fatal("accepted replay")
	}
	token, ok = h.Mint(parent, "session-a")
	if !ok {
		t.Fatal("mint expiry case")
	}
	now = now.Add(processSpawnHandleTTL)
	if _, ok := h.Consume(token, "session-a"); ok {
		t.Fatal("accepted expired handle")
	}
	if _, ok := h.Consume("missing", "session-a"); ok {
		t.Fatal("accepted missing handle")
	}
}

func TestProcessSpawnHandleConsumeIsAtomic(t *testing.T) {
	h := NewProcessSpawnHandles()
	parent := ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "trace-id", SpanID: "span-a"}
	token, ok := h.Mint(parent, "session-a")
	if !ok {
		t.Fatal("mint")
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok := h.Consume(token, "session-a"); ok {
				mu.Lock()
				accepted++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if accepted != 1 {
		t.Fatalf("accepted consumes = %d, want 1", accepted)
	}
}

func TestProcessSpawnHandlesBindDefaultSession(t *testing.T) {
	h := NewProcessSpawnHandles()
	parent := ProcessParentRef{TraceSessionID: "trace-session", AgentRunID: "run-a", TraceID: "trace-id", SpanID: "span-a"}
	token, ok := h.Mint(parent, "")
	if !ok {
		t.Fatal("mint default-session handle")
	}
	if _, ok := h.Consume(token, "session-a"); ok {
		t.Fatal("accepted default-session handle from named session")
	}
	if _, ok := h.Consume(token, ""); ok {
		t.Fatal("mismatched-session handle was not burned")
	}

	token, ok = h.Mint(parent, "")
	if !ok {
		t.Fatal("mint second default-session handle")
	}
	if got, ok := h.Consume(token, ""); !ok || got != parent {
		t.Fatalf("consume default-session handle = %+v, %v", got, ok)
	}
	if _, ok := h.Consume(token, ""); ok {
		t.Fatal("accepted replayed default-session handle")
	}
}
