package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
)

// TestSegmentNumberWithoutMeta: when .meta is lost, the next segment is still
// numbered above the ones that exist. No segment is overwritten, and the
// records stay in order.
func TestSegmentNumberWithoutMeta(t *testing.T) {
	s := NewAuditSpool(filepath.Join(t.TempDir(), "audit.jsonl"), 3000)
	var want []string
	add := func(n int) { // each record fills a segment
		for range n {
			record := decisionRecord(t, strconv.Itoa(len(want)+1), 290)
			mustAppend(t, s, record)
			want = append(want, string(record))
		}
	}
	add(4)
	if err := os.Remove(s.metaPath()); err != nil {
		t.Fatal(err)
	}
	add(3)
	if got := spoolLines(t, s); !slices.Equal(got, want) {
		t.Errorf("%d records left, want all %d in order:\n%.60q", len(got), len(want), got)
	}
	segs, err := s.segments()
	if err != nil {
		t.Fatal(err)
	}
	if len(segs) != 6 {
		t.Errorf("%d segments, want 6", len(segs))
	}
}
