package runtime

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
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
		t.Fatalf("acknowledged canonical session = %v, %v; want true", ok, err)
	}
}

func TestCanonicalSessionRegistryPersistsCatalogAcknowledgements(t *testing.T) {
	dir := t.TempDir()
	registry, err := OpenCanonicalSessionRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.ObserveTraceFlush([]string{coordSessionA}, []string{coordSessionA}, CanonicalIDs{}); err != nil {
		t.Fatal(err)
	}
	restarted, err := OpenCanonicalSessionRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := restarted.IsCanonicalSession(context.Background(), coordSessionA); err != nil || !ok {
		t.Fatalf("persisted canonical session=%v err=%v", ok, err)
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
