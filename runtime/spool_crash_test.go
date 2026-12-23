package runtime

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// lossCount reads one loss counter from the queue's .meta file.
func lossCount(t *testing.T, s *AuditSpool, name string) int64 {
	t.Helper()
	data, err := os.ReadFile(s.metaPath())
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	var meta struct {
		Loss map[string]int64 `json:"loss"`
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		t.Fatal(err)
	}
	return meta.Loss[name]
}

func mustAppend(t *testing.T, s *AuditSpool, record []byte) {
	t.Helper()
	if err := s.Append(EventClassDecision, record); err != nil {
		t.Fatalf("append: %v", err)
	}
}

// blockMeta makes every write of the queue's .meta file fail until the
// returned function runs.
func blockMeta(t *testing.T, s *AuditSpool) (unblock func()) {
	t.Helper()
	if err := os.Mkdir(s.metaPath(), 0o755); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := os.Remove(s.metaPath()); err != nil {
			t.Fatal(err)
		}
	}
}

// TestNothingIsEvictedBeforeItIsCounted: while the count cannot be saved, the
// record stays.
func TestNothingIsEvictedBeforeItIsCounted(t *testing.T) {
	s := NewAuditSpool(filepath.Join(t.TempDir(), "audit.jsonl"), 400)
	mustAppend(t, s, decisionRecord(t, "r1", 300))
	unblock := blockMeta(t, s)
	if err := s.Append(EventClassDecision, decisionRecord(t, "r2", 300)); err == nil {
		t.Fatal("append succeeded without a saved count")
	}
	if n := len(spoolLines(t, s)); n != 1 {
		t.Fatalf("%d records left, want r1", n)
	}
	unblock()
	mustAppend(t, s, decisionRecord(t, "r2", 300))
	if n, lost := len(spoolLines(t, s)), lossCount(t, s, "evicted_records"); n != 1 || lost != 1 {
		t.Fatalf("%d records left and %d counted, want r2 left and r1 counted", n, lost)
	}
}

// TestKilledWriterNeverCountsTooLittle kills writers at random points of an
// append. Every record a writer reported as written is still in the queue or
// counted; the count may be too high, never too low.
func TestKilledWriterNeverCountsTooLittle(t *testing.T) {
	if testing.Short() {
		t.Skip("spawns subprocesses")
	}
	s := NewAuditSpool(filepath.Join(t.TempDir(), "audit.jsonl"), 3000)
	written := 0
	for round := 0; round < 25; round++ {
		cmd := exec.Command(os.Args[0], "-test.run=^TestCrashHelperProcess$")
		cmd.Env = append(os.Environ(), "KEI_CRASH_HELPER_PATH="+s.path, fmt.Sprintf("KEI_CRASH_HELPER_ID=%d", round))
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		acks := bufio.NewScanner(out)
		for n := 0; acks.Scan(); n++ {
			written++
			if n == 5 {
				time.AfterFunc(time.Duration(round)*time.Millisecond, func() { _ = cmd.Process.Kill() })
			}
		}
		_ = cmd.Wait()
		kept, counted := int64(len(spoolLines(t, s))), lossCount(t, s, "evicted_records")
		if kept+counted < int64(written) {
			t.Fatalf("round %d: %d written, but only %d kept and %d counted", round, written, kept, counted)
		}
	}
	if written < 25*5 {
		t.Fatalf("the writers wrote only %d records", written)
	}
}

// TestCrashHelperProcess is the writer of the test above. It writes until it is
// killed.
func TestCrashHelperProcess(t *testing.T) {
	path := os.Getenv("KEI_CRASH_HELPER_PATH")
	if path == "" {
		t.Skip("helper process only")
	}
	for i := 0; i < 5000; i++ {
		if err := AppendDecisionEvent(path, 3000, ev(fmt.Sprintf("p%s-%d", os.Getenv("KEI_CRASH_HELPER_ID"), i))); err != nil {
			os.Exit(1)
		}
		fmt.Println("written")
	}
}
