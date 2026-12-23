package runtime

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSegmentNumberIsNotUsedAgain: a writer of an earlier release died after it
// sealed segment 1 and before it saved the next number, and part of segment 1
// was sent. The saved position must not match a later segment.
func TestSegmentNumberIsNotUsedAgain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s := NewAuditSpool(path, 1000)
	mustAppend(t, s, decisionRecord(t, "r1", 45))
	mustAppend(t, s, decisionRecord(t, "r2", 45))
	if err := os.Rename(path, s.segmentPath(1)); err != nil {
		t.Fatal(err)
	}
	client := &failAfterFlushClient{okBatches: 1}
	if _, err := NewCollector(path, client, 1).Run(context.Background()); err == nil {
		t.Fatal("expected the collector to stop after one record")
	}
	mustAppend(t, s, decisionRecord(t, "r3", 950)) // evicts segment 1
	mustAppend(t, s, decisionRecord(t, "r4", 45))  // seals r3

	client.okBatches = -1
	if _, err := NewCollector(path, client, 1).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(client.spans(), ","); got != "r1,r3,r4" {
		t.Errorf("sent %s, want r1,r3,r4", got)
	}
	if lost := lossCount(t, s, "evicted_records"); lost != 1 {
		t.Errorf("%d records counted as lost, want r2 only", lost)
	}
}

// TestSegmentNumberIsSavedFirst: no segment gets a number that is not saved as
// used yet, by a writer or by the collector.
func TestSegmentNumberIsSavedFirst(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	s := NewAuditSpool(path, 1000)
	mustAppend(t, s, decisionRecord(t, "r1", 90))
	unblock := blockMeta(t, s)
	if err := s.Append(EventClassDecision, decisionRecord(t, "r2", 90)); err == nil {
		t.Error("append succeeded without a saved number")
	}
	if _, err := NewCollector(path, &fakeFlushClient{}, 1).Run(context.Background()); err == nil {
		t.Error("the collector sealed a segment without a saved number")
	}
	if segs, err := s.segments(); err != nil || len(segs) != 0 {
		t.Fatalf("segments %v, %v, want none", segs, err)
	}
	unblock()
	mustAppend(t, s, decisionRecord(t, "r2", 90))
	if n := len(spoolLines(t, s)); n != 2 {
		t.Fatalf("%d records left, want 2", n)
	}
}
