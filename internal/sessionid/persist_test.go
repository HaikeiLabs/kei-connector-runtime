package sessionid

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

const day = 24 * time.Hour

// clock is a settable time source for Open. The background writer reads it
// concurrently, so it is guarded.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	c.t = t
	c.mu.Unlock()
}

func newClock() *clock { return &clock{t: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)} }

func mustOpen(t *testing.T, dir string, c *clock) *Resolver {
	t.Helper()
	r, err := Open(dir, 30*day, c.now)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// mustClose stops r's background writer and writes its final state, as the
// daemon does at shutdown.
func mustClose(t *testing.T, r *Resolver) {
	t.Helper()
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestOpenMissingFileLoadsEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	r := mustOpen(t, dir, newClock())
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "a"})
	mustClose(t, r)
	info, err := os.Stat(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("stat sessions file after a mint: %v", err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("sessions file mode = %o, want 600", mode)
	}
}

func TestOpenCorruptFileLoadsEmpty(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := mustOpen(t, dir, newClock())
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "a"})
}

func TestOpenRejectsNonPositiveTTL(t *testing.T) {
	if _, err := Open(t.TempDir(), 0, time.Now); err == nil {
		t.Fatal("Open with ttl 0 succeeded, want an error")
	}
}

func TestRestartKeepsSessionAndRunIDs(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	r := mustOpen(t, dir, c)
	h := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "native", KSToken: "ks_h"})
	sdk := mustResolve(t, r, Request{KSToken: "ks_sdk"})
	root, err := r.RunID(h.TraceSessionID, RootRun)
	if err != nil {
		t.Fatalf("RunID root: %v", err)
	}
	sub, err := r.RunID(h.TraceSessionID, "subagent-1")
	if err != nil {
		t.Fatalf("RunID subagent: %v", err)
	}
	mustClose(t, r)

	r2 := mustOpen(t, dir, c)
	cases := []struct {
		name string
		req  Request
		want Session
	}{
		{name: "harness key", req: Request{HarnessKind: "claude", HarnessSessionID: "native"}, want: h},
		{name: "ks key of a harness session", req: Request{KSToken: "ks_h"}, want: h},
		{name: "ks only session", req: Request{KSToken: "ks_sdk"}, want: sdk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mustResolve(t, r2, tc.req); got != tc.want {
				t.Fatalf("after restart Resolve(%+v) = %+v, want %+v", tc.req, got, tc.want)
			}
		})
	}
	for key, want := range map[string]uuid.UUID{RootRun: root, "subagent-1": sub} {
		got, err := r2.RunID(h.TraceSessionID, key)
		if err != nil || got != want {
			t.Fatalf("after restart RunID(%s) = %s, %v; want %s", key, got, err, want)
		}
	}
}

func TestTTLCountsFromLastUse(t *testing.T) {
	req := Request{HarnessKind: "claude", HarnessSessionID: "native"}
	cases := []struct {
		name     string
		hitAfter time.Duration // a hit after this long, 0 for none
		reopenAt time.Duration
		wantSame bool
	}{
		{name: "used 10 days ago still resolves", reopenAt: 10 * day, wantSame: true},
		{name: "unused for 31 days mints a new id", reopenAt: 31 * day, wantSame: false},
		{name: "a hit at day 20 keeps it alive at day 45", hitAfter: 20 * day, reopenAt: 45 * day, wantSame: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			c := newClock()
			start := c.now()
			r := mustOpen(t, dir, c)
			first := mustResolve(t, r, req)
			if tc.hitAfter > 0 {
				c.set(start.Add(tc.hitAfter))
				mustResolve(t, r, req)
				if err := r.Save(); err != nil {
					t.Fatalf("Save: %v", err)
				}
			}
			mustClose(t, r)
			c.set(start.Add(tc.reopenAt))
			got := mustResolve(t, mustOpen(t, dir, c), req)
			if (got.TraceSessionID == first.TraceSessionID) != tc.wantSame {
				t.Fatalf("after reopen at +%s got %s, first %s, want same=%v", tc.reopenAt, got.TraceSessionID, first.TraceSessionID, tc.wantSame)
			}
		})
	}
}

func TestTTLExpiresInMemory(t *testing.T) {
	c := newClock()
	r := mustOpen(t, t.TempDir(), c)
	req := Request{KSToken: "ks_idle"}
	first := mustResolve(t, r, req)
	c.set(c.now().Add(31 * day))
	if got := mustResolve(t, r, req); got.TraceSessionID == first.TraceSessionID {
		t.Fatalf("a session idle for 31 days still resolved to %s", got.TraceSessionID)
	}
}

func TestSessionsFileNeverHoldsRawToken(t *testing.T) {
	dir := t.TempDir()
	r := mustOpen(t, dir, newClock())
	mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "native", KSToken: "ks_secret_harness"})
	mustResolve(t, r, Request{KSToken: "ks_secret_sdk"})
	if err := r.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("ks_secret")) {
		t.Fatalf("sessions file holds a raw ks_ token:\n%s", raw)
	}
}

func TestPIDFallbackIsNotPersisted(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	req := Request{HarnessKind: "claude", HarnessSessionID: "4242", PIDFallback: true}
	r := mustOpen(t, dir, c)
	first := mustResolve(t, r, req)
	mustClose(t, r)
	got := mustResolve(t, mustOpen(t, dir, c), req)
	if got.TraceSessionID == first.TraceSessionID {
		t.Fatalf("pid fallback session %s survived a restart; it cannot be resumed", first.TraceSessionID)
	}
}

func TestSaveLeavesNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	r := mustOpen(t, dir, newClock())
	mustResolve(t, r, Request{KSToken: "ks_a"})
	if err := r.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	// Save does not wait for a write the background writer still has to do,
	// and that write has a temp file while it runs. Close stops the writer.
	mustClose(t, r)
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != FileName {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("state dir holds %v, want only %s", names, FileName)
	}
}

func TestRunID(t *testing.T) {
	r := New()
	s := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "native"})
	other := mustResolve(t, r, Request{HarnessKind: "claude", HarnessSessionID: "other"})
	root, err := r.RunID(s.TraceSessionID, RootRun)
	if err != nil {
		t.Fatalf("RunID: %v", err)
	}
	if root.Version() != 7 {
		t.Fatalf("RunID = %s, want a version 7 uuid", root)
	}
	cases := []struct {
		name     string
		session  Session
		key      string
		wantSame bool
	}{
		{name: "same session and key", session: s, key: RootRun, wantSame: true},
		{name: "subagent key", session: s, key: "subagent-1", wantSame: false},
		{name: "root of another session", session: other, key: RootRun, wantSame: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := r.RunID(tc.session.TraceSessionID, tc.key)
			if err != nil {
				t.Fatalf("RunID: %v", err)
			}
			if (got == root) != tc.wantSame {
				t.Fatalf("RunID(%s) = %s, root %s, want same=%v", tc.key, got, root, tc.wantSame)
			}
		})
	}
}

func TestRunIDErrors(t *testing.T) {
	r := New()
	s := mustResolve(t, r, Request{KSToken: "ks_a"})
	if _, err := r.RunID(newV7(), RootRun); !errors.Is(err, ErrUnknownSession) {
		t.Fatalf("RunID on an unknown session error = %v, want ErrUnknownSession", err)
	}
	if _, err := r.RunID(s.TraceSessionID, ""); !errors.Is(err, ErrNoRunKey) {
		t.Fatalf("RunID with an empty run key error = %v, want ErrNoRunKey", err)
	}
}

func TestConcurrentMintsAllSurviveRestart(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	r := mustOpen(t, dir, c)
	const n = 200
	ids := make([]uuid.UUID, n)
	runs := make([]uuid.UUID, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			s, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "s-" + strconv.Itoa(i)})
			if err != nil {
				t.Errorf("Resolve: %v", err)
				return
			}
			ids[i] = s.TraceSessionID
			if runs[i], err = r.RunID(s.TraceSessionID, RootRun); err != nil {
				t.Errorf("RunID: %v", err)
			}
		}(i)
	}
	wg.Wait()
	mustClose(t, r)
	r2 := mustOpen(t, dir, c)
	for i := 0; i < n; i++ {
		s := mustResolve(t, r2, Request{HarnessKind: "claude", HarnessSessionID: "s-" + strconv.Itoa(i)})
		if s.TraceSessionID != ids[i] {
			t.Fatalf("session %d after restart = %s, want %s", i, s.TraceSessionID, ids[i])
		}
		if run, err := r2.RunID(ids[i], RootRun); err != nil || run != runs[i] {
			t.Fatalf("root run %d after restart = %s, %v; want %s", i, run, err, runs[i])
		}
	}
}

// TestLoadNeverWrites: a copy beside the process that owns the map knows its
// sessions, and keeps its own changes in memory.
func TestLoadNeverWrites(t *testing.T) {
	dir := t.TempDir()
	if r, err := Load(dir, time.Hour, time.Now); err != nil || r == nil {
		t.Fatalf("no file: %v", err)
	}
	owner, err := Open(dir, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	want, err := owner.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "known"})
	if err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	r, err := Load(dir, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "known"}); err != nil || got.TraceSessionID != want.TraceSessionID {
		t.Errorf("known session: %v %v, want %v", got.TraceSessionID, err, want.TraceSessionID)
	}
	if _, err := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "new"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(filepath.Join(dir, FileName)); err != nil || string(after) != string(before) {
		t.Errorf("the file changed: %v", err)
	}
}
