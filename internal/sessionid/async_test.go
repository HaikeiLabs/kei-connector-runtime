package sessionid

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// gatedWriter blocks every file write until release is closed and counts
// the writes it was asked to do.
type gatedWriter struct {
	release chan struct{}
	calls   atomic.Int32
}

func newGatedWriter() *gatedWriter { return &gatedWriter{release: make(chan struct{})} }

func (g *gatedWriter) write(path string, data []byte) error {
	g.calls.Add(1)
	<-g.release
	return writeAtomic(path, data)
}

func openWithWriter(t *testing.T, dir string, write func(string, []byte) error) *Resolver {
	t.Helper()
	r, err := openWith(dir, 30*day, newClock().now, write)
	if err != nil {
		t.Fatalf("openWith: %v", err)
	}
	return r
}

// eventually polls cond for up to 5s.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMintDoesNotWaitOnWriter(t *testing.T) {
	cases := []struct {
		name string
		do   func(r *Resolver) error
	}{
		{name: "harness mint", do: func(r *Resolver) error {
			_, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "a"})
			return err
		}},
		{name: "ks only mint", do: func(r *Resolver) error {
			_, err := r.Resolve(Request{KSToken: "ks_a"})
			return err
		}},
		{name: "ks remap onto a harness session", do: func(r *Resolver) error {
			_, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "a", KSToken: "ks_b"})
			return err
		}},
		{name: "run mint", do: func(r *Resolver) error {
			s, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "a"})
			if err != nil {
				return err
			}
			_, err = r.RunID(s.TraceSessionID, RootRun)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			g := newGatedWriter()
			r := openWithWriter(t, t.TempDir(), g.write)
			defer func() {
				close(g.release)
				mustClose(t, r)
			}()
			done := make(chan error, 1)
			go func() { done <- tc.do(r) }()
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("call failed: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("the minting call blocked on the file writer")
			}
		})
	}
}

func TestBackgroundWriterPersistsWithoutSave(t *testing.T) {
	dir := t.TempDir()
	r := mustOpen(t, dir, newClock())
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "a"})
	eventually(t, "the background writer to create "+FileName, func() bool {
		_, err := os.Stat(filepath.Join(dir, FileName))
		return err == nil
	})
}

func TestBackgroundWritesCoalesce(t *testing.T) {
	dir := t.TempDir()
	g := newGatedWriter()
	r := openWithWriter(t, dir, g.write)
	const n = 100
	for i := 0; i < n; i++ {
		mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "s-" + strconv.Itoa(i)})
	}
	close(g.release)
	// The latest snapshot reaches disk without Save: wait until a reload holds
	// the last session.
	eventually(t, "the last mint to reach disk", func() bool { return countSessions(t, dir) == n })
	if calls := g.calls.Load(); calls > 3 {
		t.Fatalf("%d mints caused %d file writes, want them coalesced into at most 3", n, calls)
	}
	mustClose(t, r)
}

// countSessions reads the sessions file without opening a Resolver (whose
// Close would write the file), returning -1 while it is missing or partial.
func countSessions(t *testing.T, dir string) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		return -1
	}
	var m fileMap
	if json.Unmarshal(raw, &m) != nil {
		return -1
	}
	return len(m.Sessions)
}

func TestBackgroundWriteErrorIsReported(t *testing.T) {
	boom := errors.New("disk full")
	var fail atomic.Bool
	fail.Store(true)
	r := openWithWriter(t, t.TempDir(), func(path string, data []byte) error {
		if fail.Load() {
			return boom
		}
		return writeAtomic(path, data)
	})
	mustResolve(t, r, Request{KSToken: "ks_a"})
	eventually(t, "Err to report the failed write", func() bool { return errors.Is(r.Err(), boom) })
	fail.Store(false)
	if err := r.Save(); err != nil {
		t.Fatalf("Save after the disk recovered: %v", err)
	}
	if err := r.Err(); err != nil {
		t.Fatalf("Err after a successful Save = %v, want nil", err)
	}
	mustClose(t, r)
}

func TestCloseIsIdempotent(t *testing.T) {
	r := mustOpen(t, t.TempDir(), newClock())
	mustResolve(t, r, Request{KSToken: "ks_a"})
	mustClose(t, r)
	mustClose(t, r)
}
