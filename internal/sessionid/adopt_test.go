package sessionid

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

func mustV7(t *testing.T) uuid.UUID {
	t.Helper()
	id, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The catalog kept an earlier trace session for this harness session (first
// wins, spec §2), for example after sessions.json was lost. The daemon adopts
// it: later records of the session, through either key, use the canonical ID,
// and the session's runs come with it.
func TestAdoptSessionRekeysEveryKey(t *testing.T) {
	r := New()
	req := Request{HarnessKind: "claude", HarnessSessionID: "native-1", KSToken: "ks_a"}
	s, err := r.Resolve(req)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := r.RunID(s.TraceSessionID, RootRun)
	child, _ := r.RunID(s.TraceSessionID, "agent-1")
	canonical := mustV7(t)

	if !r.AdoptSession(s.TraceSessionID, canonical) {
		t.Fatal("AdoptSession reported no change")
	}
	got, _ := r.Resolve(req)
	if got.TraceSessionID != canonical {
		t.Fatalf("harness key resolves to %s, want canonical %s", got.TraceSessionID, canonical)
	}
	if got.Kind != "claude" || got.HarnessSessionID != "native-1" || got.Source != SourceHarness {
		t.Fatalf("adopted session lost its key fields: %+v", got)
	}
	if ks, _ := r.Resolve(Request{KSToken: "ks_a"}); ks.TraceSessionID != canonical {
		t.Fatalf("ks key resolves to %s, want canonical %s", ks.TraceSessionID, canonical)
	}
	if run, _ := r.RunID(canonical, RootRun); run != root {
		t.Fatalf("root run after adoption = %s, want %s", run, root)
	}
	if run, _ := r.RunID(canonical, "agent-1"); run != child {
		t.Fatalf("child run after adoption = %s, want %s", run, child)
	}
	if _, err := r.RunID(s.TraceSessionID, RootRun); err != ErrUnknownSession {
		t.Fatalf("the losing session still resolves runs: %v", err)
	}
}

// When the canonical session is already in the map, the losing entry merges
// into it: the canonical entry's runs win, runs it lacks are kept.
func TestAdoptSessionMergesIntoAnExistingEntry(t *testing.T) {
	r := New()
	winner, _ := r.Resolve(Request{KSToken: "ks_w"})
	winnerRoot, _ := r.RunID(winner.TraceSessionID, RootRun)
	loser, _ := r.Resolve(Request{HarnessKind: "codex", HarnessSessionID: "n-2"})
	_, _ = r.RunID(loser.TraceSessionID, RootRun)
	loserChild, _ := r.RunID(loser.TraceSessionID, "sub-1")

	if !r.AdoptSession(loser.TraceSessionID, winner.TraceSessionID) {
		t.Fatal("AdoptSession reported no change")
	}
	got, _ := r.Resolve(Request{HarnessKind: "codex", HarnessSessionID: "n-2"})
	if got.TraceSessionID != winner.TraceSessionID {
		t.Fatalf("harness key resolves to %s, want %s", got.TraceSessionID, winner.TraceSessionID)
	}
	if run, _ := r.RunID(winner.TraceSessionID, RootRun); run != winnerRoot {
		t.Fatalf("root run = %s, want the canonical entry's %s", run, winnerRoot)
	}
	if run, _ := r.RunID(winner.TraceSessionID, "sub-1"); run != loserChild {
		t.Fatalf("merged child run = %s, want %s", run, loserChild)
	}
}

// The catalog kept an earlier agent run for (session, run key); the daemon
// adopts it, so a lost state file never makes a second root run.
func TestAdoptRun(t *testing.T) {
	r := New()
	s, _ := r.Resolve(Request{HarnessKind: "claude", HarnessSessionID: "native-1"})
	submitted, _ := r.RunID(s.TraceSessionID, RootRun)
	canonical := mustV7(t)
	if !r.AdoptRun(submitted, canonical) {
		t.Fatal("AdoptRun reported no change")
	}
	if run, _ := r.RunID(s.TraceSessionID, RootRun); run != canonical {
		t.Fatalf("root run = %s, want canonical %s", run, canonical)
	}
}

func TestAdoptUnknownOrSameIsANoOp(t *testing.T) {
	r := New()
	s, _ := r.Resolve(Request{KSToken: "ks_a"})
	run, _ := r.RunID(s.TraceSessionID, RootRun)
	cases := []struct {
		name string
		do   func() bool
	}{
		{"unknown session", func() bool { return r.AdoptSession(mustV7(t), mustV7(t)) }},
		{"same session", func() bool { return r.AdoptSession(s.TraceSessionID, s.TraceSessionID) }},
		{"unknown run", func() bool { return r.AdoptRun(mustV7(t), mustV7(t)) }},
		{"same run", func() bool { return r.AdoptRun(run, run) }},
		{"nil canonical session", func() bool { return r.AdoptSession(s.TraceSessionID, uuid.Nil) }},
		{"nil canonical run", func() bool { return r.AdoptRun(run, uuid.Nil) }},
	}
	for _, tc := range cases {
		if tc.do() {
			t.Errorf("%s: reported a change", tc.name)
		}
	}
	if got, _ := r.Resolve(Request{KSToken: "ks_a"}); got.TraceSessionID != s.TraceSessionID {
		t.Fatal("a no-op adoption changed the session")
	}
}

// Adopted IDs survive a restart.
func TestAdoptedIDsArePersisted(t *testing.T) {
	dir := t.TempDir()
	now := func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	r, err := Open(dir, 720*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	req := Request{HarnessKind: "claude", HarnessSessionID: "native-1", KSToken: "ks_a"}
	s, _ := r.Resolve(req)
	root, _ := r.RunID(s.TraceSessionID, RootRun)
	canonicalSession, canonicalRun := mustV7(t), mustV7(t)
	r.AdoptSession(s.TraceSessionID, canonicalSession)
	r.AdoptRun(root, canonicalRun)
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}

	again, err := Open(dir, 720*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	got, _ := again.Resolve(req)
	if got.TraceSessionID != canonicalSession {
		t.Fatalf("after restart the session is %s, want %s", got.TraceSessionID, canonicalSession)
	}
	if run, _ := again.RunID(canonicalSession, RootRun); run != canonicalRun {
		t.Fatalf("after restart the root run is %s, want %s", run, canonicalRun)
	}
}
