package runtime

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/google/uuid"
)

const (
	coordSessionA = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
	coordSessionB = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4f"
)

func TestCanonicalSessionRegistryRequiresAcknowledgementAndTracksAlias(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionA); err != nil || ok {
		t.Fatalf("unacknowledged session = %v, %v; want false", ok, err)
	}
	registry.ObserveFlush([]string{coordSessionA}, CanonicalIDs{Sessions: []CanonicalID{{Submitted: coordSessionA, Canonical: coordSessionB}}})
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionA); err != nil || ok {
		t.Fatalf("remapped session = %v, %v; want false", ok, err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionB); err != nil || !ok {
		t.Fatalf("catalog canonical session = %v, %v; want true", ok, err)
	}
	registry.ObserveFlush([]string{coordSessionB}, CanonicalIDs{})
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionB); err != nil || !ok {
		t.Fatalf("known catalog canonical session = %v, %v; want true", ok, err)
	}
	accepted := "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d50"
	registry.ObserveFlush([]string{accepted}, CanonicalIDs{})
	if ok, err := registry.IsCanonicalSession(context.Background(), accepted); err != nil || !ok {
		t.Fatalf("accepted session without alias pair = %v, %v; want true", ok, err)
	}
}

func TestCanonicalSessionGateDoesNotRequireRunAcknowledgement(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	if err := registry.ObserveTraceFlush(nil, nil, CanonicalIDs{Sessions: []CanonicalID{{Submitted: coordSessionA, Canonical: coordSessionB}}}); err != nil {
		t.Fatal(err)
	}
	trace := traceref.TraceRef{TraceSessionID: uuid.MustParse(coordSessionA), AgentRunID: uuid.MustParse("0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71"), Linkage: traceref.LinkageNone}
	resolved, ready, err := registry.ResolveCanonicalTrace(context.Background(), trace)
	if err != nil || !ready || resolved.TraceSessionID.String() != coordSessionB || resolved.AgentRunID != trace.AgentRunID {
		t.Fatalf("session-only gate resolved=%+v ready=%v err=%v", resolved, ready, err)
	}
}

func TestCanonicalRegistryNoopFlushDoesNotPersist(t *testing.T) {
	registry, err := OpenCanonicalSessionRegistry(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ObserveTraceFlush([]string{coordSessionA}, []string{coordSessionB}, CanonicalIDs{}); err != nil {
		t.Fatal(err)
	}
	registry.mu.Lock()
	registry.path = filepath.Join(t.TempDir(), "missing", "registry.json")
	registry.mu.Unlock()
	if err := registry.ObserveTraceFlush([]string{coordSessionA}, []string{coordSessionB}, CanonicalIDs{}); err != nil {
		t.Fatalf("no-op flush attempted persistence: %v", err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionA); err != nil || !ok {
		t.Fatalf("no-op flush changed registry health: canonical=%v err=%v", ok, err)
	}
}

func TestCanonicalRegistryPurgingLifecycleClearsAcknowledgedIDs(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	if err := registry.ObserveTraceFlush([]string{coordSessionA}, []string{coordSessionB}, CanonicalIDs{}); err != nil {
		t.Fatal(err)
	}
	if err := registry.ClearAfterTranscriptPurge(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{coordSessionA, coordSessionB} {
		if ok, err := registry.IsCanonicalSession(context.Background(), id); err != nil || ok {
			t.Fatalf("purged session %s remains canonical=%v err=%v", id, ok, err)
		}
	}
}

func TestCanonicalRegistryPrunesOnlyUnreferencedIDsAtCapacity(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	newID := func() string {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	activeSession, activeRun := newID(), newID()
	registry.mu.Lock()
	for i := 0; i < canonicalRegistryMaxIDs; i++ {
		session, run := newID(), newID()
		registry.sessions[session] = session
		registry.runs[run] = run
	}
	registry.sessions[activeSession] = activeSession
	registry.runs[activeRun] = activeRun
	registry.mu.Unlock()
	providerCalls := 0
	registry.SetReferenceProvider(func() (CanonicalRegistryReferences, error) {
		providerCalls++
		return CanonicalRegistryReferences{
			Sessions: map[string]struct{}{activeSession: {}},
			Runs:     map[string]struct{}{activeRun: {}},
		}, nil
	})
	newSession, newRun := newID(), newID()
	if err := registry.ObserveTraceFlush([]string{newSession}, []string{newRun}, CanonicalIDs{}); err != nil {
		t.Fatal(err)
	}
	if err := registry.ObserveTraceFlush([]string{newSession}, []string{newRun}, CanonicalIDs{}); err != nil {
		t.Fatalf("successful prune/new insert was reported at capacity on replay: %v", err)
	}
	if providerCalls != 1 {
		t.Fatalf("reference provider called %d times; expected one throttled prune", providerCalls)
	}
	registry.mu.RLock()
	defer registry.mu.RUnlock()
	if _, ok := registry.sessions[activeSession]; !ok {
		t.Fatal("active session was pruned")
	}
	if _, ok := registry.runs[activeRun]; !ok {
		t.Fatal("active run was pruned")
	}
	if _, ok := registry.sessions[newSession]; !ok {
		t.Fatalf("new acknowledged session was not admitted after pruning: sessions=%d", len(registry.sessions))
	}
	if _, ok := registry.runs[newRun]; !ok {
		t.Fatalf("new acknowledged run was not admitted after pruning: runs=%d", len(registry.runs))
	}
}

func TestCanonicalRegistryCountsFailClosedPruneReferenceScanFailures(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	newID := func() string {
		id, err := uuid.NewV7()
		if err != nil {
			t.Fatal(err)
		}
		return id.String()
	}
	for i := 0; i < canonicalRegistryMaxIDs; i++ {
		id := newID()
		registry.sessions[id] = id
	}
	registry.SetReferenceProvider(func() (CanonicalRegistryReferences, error) {
		return CanonicalRegistryReferences{}, errors.New("source spool is malformed")
	})
	newSession := newID()
	if err := registry.ObserveTraceFlush([]string{newSession}, nil, CanonicalIDs{}); err == nil {
		t.Fatal("malformed reference scan did not fail closed")
	}
	if got := registry.PruneScanFailures(); got != 1 {
		t.Fatalf("prune reference scan failure count=%d, want 1", got)
	}
	if len(registry.sessions) != canonicalRegistryMaxIDs {
		t.Fatalf("failed scan changed registry size: %d", len(registry.sessions))
	}
	if _, ok := registry.sessions[newSession]; ok {
		t.Fatal("failed scan admitted an unacknowledged new mapping")
	}
}

func TestCanonicalRegistryCapacityRetainsExistingIDsAndRejectsNew(t *testing.T) {
	ids := make(map[string]string, canonicalRegistryMaxIDs)
	for i := 0; i < canonicalRegistryMaxIDs; i++ {
		key := fmt.Sprintf("id-%d", i)
		ids[key] = key
	}
	if changed, full := setCanonicalMapping(ids, "new-id", "new-id"); changed || !full || len(ids) != canonicalRegistryMaxIDs {
		t.Fatalf("new mapping changed=%v full=%v len=%d", changed, full, len(ids))
	}
	if changed, full := setCanonicalMapping(ids, "id-1", "canonical-id"); !changed || full || ids["id-1"] != "canonical-id" {
		t.Fatalf("existing mapping update changed=%v full=%v value=%q", changed, full, ids["id-1"])
	}
}

func TestCanonicalSessionRegistryPersistsCatalogAcknowledgements(t *testing.T) {
	dir := t.TempDir()
	registry, err := OpenCanonicalSessionRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ObserveTraceFlush([]string{coordSessionA}, []string{coordSessionB}, CanonicalIDs{}); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenCanonicalSessionRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := restarted.IsCanonicalSession(context.Background(), coordSessionA); err != nil || !ok {
		t.Fatalf("persisted canonical session=%v err=%v", ok, err)
	}
	resolved, ready, err := restarted.ResolveCanonicalTrace(context.Background(), traceref.TraceRef{TraceSessionID: uuid.MustParse(coordSessionA), AgentRunID: uuid.MustParse(coordSessionB), Linkage: traceref.LinkageNone})
	if err != nil || !ready || resolved.AgentRunID.String() != coordSessionB {
		t.Fatalf("persisted canonical run=%+v ready=%v err=%v", resolved, ready, err)
	}
}

func TestAuditYieldGateOrdersAuditAheadOfTranscriptBatch(t *testing.T) {
	gate := NewAuditYieldGate()
	gate.MarkAuditDrained()
	releaseTranscript, admitted, err := gate.BeginTranscriptBatch(context.Background())
	if err != nil || !admitted {
		t.Fatalf("initial transcript admission = %v, %v", admitted, err)
	}
	gate.MarkAuditPending()

	auditStarted := make(chan func(), 1)
	go func() {
		release, err := gate.BeginAuditFlush(context.Background())
		if err != nil {
			auditStarted <- nil
			return
		}
		auditStarted <- release
	}()
	select {
	case <-auditStarted:
		t.Fatal("audit flush raced ahead of active transcript batch")
	case <-time.After(20 * time.Millisecond):
	}
	if _, admitted, err := gate.BeginTranscriptBatch(context.Background()); err != nil || admitted {
		t.Fatalf("transcript admitted while audit pending: admitted=%v err=%v", admitted, err)
	}
	releaseTranscript()

	var releaseAudit func()
	select {
	case releaseAudit = <-auditStarted:
		if releaseAudit == nil {
			t.Fatal("audit flush failed to acquire lane")
		}
	case <-time.After(time.Second):
		t.Fatal("pending audit flush did not acquire lane")
	}
	if _, admitted, err := gate.BeginTranscriptBatch(context.Background()); err != nil || admitted {
		t.Fatalf("transcript admitted during audit flush: admitted=%v err=%v", admitted, err)
	}
	releaseAudit()
	if _, admitted, err := gate.BeginTranscriptBatch(context.Background()); err != nil || admitted {
		t.Fatalf("transcript admitted before audit spool drain: admitted=%v err=%v", admitted, err)
	}
	gate.MarkAuditDrained()
	release, admitted, err := gate.BeginTranscriptBatch(context.Background())
	if err != nil || !admitted {
		t.Fatalf("transcript admission after drain = %v, %v", admitted, err)
	}
	release()
}

func TestCollectorDrainReleasesTranscriptYieldGate(t *testing.T) {
	gate := NewAuditYieldGate()
	path := filepath.Join(t.TempDir(), "audit", "events.jsonl")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	collector := NewCollector(path, nil, 10)
	collector.AuditYieldGate = gate
	if _, err := collector.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	release, admitted, err := gate.BeginTranscriptBatch(context.Background())
	if err != nil || !admitted {
		t.Fatalf("transcript gate after successful empty audit drain = %v, %v", admitted, err)
	}
	release()
}

func TestAuditSpoolAppendMarksYieldGatePending(t *testing.T) {
	gate := NewAuditYieldGate()
	gate.MarkAuditDrained()
	spool := NewAuditSpool(t.TempDir()+"/audit.jsonl", 1<<20)
	spool.SetAuditYieldGate(gate)
	if err := spool.Append(EventClassDecision, []byte(`{"span_id":"spn_1"}`)); err != nil {
		t.Fatal(err)
	}
	if _, admitted, err := gate.BeginTranscriptBatch(context.Background()); err != nil || admitted {
		t.Fatalf("transcript admitted after audit append: admitted=%v err=%v", admitted, err)
	}
}
