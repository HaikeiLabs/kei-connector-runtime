package diagnostics

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// ProcessParentRef is resolved by the runtime from its active Pi run registry.
// SpanID and TraceID are runtime-minted and must never be accepted from a caller.
type ProcessParentRef struct {
	TraceSessionID string
	AgentRunID     string
	TraceID        string
	SpanID         string
}

type processSpawnHandle struct {
	parent  ProcessParentRef
	session string
	expires time.Time
}

// ProcessSpawnHandles is a process-local, one-use handle registry. It carries
// correlation only and is deliberately independent of authorization and audit.
type ProcessSpawnHandles struct {
	mu      sync.Mutex
	now     func() time.Time
	ttl     time.Duration
	handles map[string]processSpawnHandle
}

const (
	ProcessSpawnMintPath    = "/v1/process-spawn:mint"
	ProcessSpawnConsumePath = "/v1/process-spawn:consume"
	processSpawnHandleTTL   = 15 * time.Second
)

type ProcessSpawnParentResolver interface {
	ResolveProcessParent(traceSessionID, agentRunID string) (ProcessParentRef, bool)
}

func NewProcessSpawnHandles() *ProcessSpawnHandles {
	return &ProcessSpawnHandles{now: time.Now, ttl: processSpawnHandleTTL, handles: make(map[string]processSpawnHandle)}
}

func (h *ProcessSpawnHandles) Mint(parent ProcessParentRef, session string) (string, bool) {
	if h == nil || parent.TraceSessionID == "" || parent.AgentRunID == "" || parent.TraceID == "" || parent.SpanID == "" || session == "" {
		return "", false
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", false
	}
	token := hex.EncodeToString(raw[:])
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expireLocked()
	if len(h.handles) >= 1024 {
		return "", false
	}
	h.handles[token] = processSpawnHandle{parent: parent, session: session, expires: h.now().Add(h.ttl)}
	return token, true
}

// Consume atomically removes the handle before returning its reference. Any
// scope mismatch burns the handle, so it cannot be retried in another session.
func (h *ProcessSpawnHandles) Consume(token, session string) (ProcessParentRef, bool) {
	if h == nil || token == "" || session == "" {
		return ProcessParentRef{}, false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	hand, ok := h.handles[token]
	delete(h.handles, token)
	if !ok || !h.now().Before(hand.expires) || hand.session != session {
		return ProcessParentRef{}, false
	}
	return hand.parent, true
}

func (h *ProcessSpawnHandles) expireLocked() {
	now := h.now()
	for token, hand := range h.handles {
		if !now.Before(hand.expires) {
			delete(h.handles, token)
		}
	}
}
