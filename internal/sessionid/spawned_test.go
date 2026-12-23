package sessionid

import (
	"testing"

	"github.com/google/uuid"
)

// spawnedRunKey is the run key a spawned harness's records share; the
// collector computes it from the parent run, the harness kind and the hashed
// session reference (eng spec spawned-harness-subagent §5). The Resolver
// treats it as an opaque key.
const spawnedRunKey = "spawned:0193f6a2-7c1e-7f00-8a00-000000000001:claude_code:session:c7db22ab2ba63fe8"

// TestSpawnedRunIDJoinsTheParentSession: a spawned harness's records join
// their parent's trace session, so its runs live in the parent session's
// run map, not in a session of their own.
func TestSpawnedRunIDJoinsTheParentSession(t *testing.T) {
	r := New()
	parent := mustResolve(t, r, Request{KSToken: "ks_sdk"})

	run, err := r.SpawnedRunID(parent.TraceSessionID, spawnedRunKey)
	if err != nil {
		t.Fatalf("SpawnedRunID: %v", err)
	}
	if run.Version() != 7 {
		t.Fatalf("SpawnedRunID returned %s, want a version 7 uuid", run)
	}
	if again, err := r.SpawnedRunID(parent.TraceSessionID, spawnedRunKey); err != nil || again != run {
		t.Fatalf("SpawnedRunID again = %s, %v; want the same %s", again, err, run)
	}
	other, err := r.SpawnedRunID(parent.TraceSessionID, spawnedRunKey+":sub")
	if err != nil {
		t.Fatalf("SpawnedRunID second key: %v", err)
	}
	if other == run {
		t.Fatalf("a second run key minted the same run id %s", run)
	}

	// The parent session's own run map answers for them.
	for _, tc := range []struct {
		key  string
		want uuid.UUID
	}{{spawnedRunKey, run}, {spawnedRunKey + ":sub", other}} {
		if got, err := r.RunID(parent.TraceSessionID, tc.key); err != nil || got != tc.want {
			t.Fatalf("RunID(%s) = %s, %v; want %s", tc.key, got, err, tc.want)
		}
	}
}

// TestSpawnedRunIDMintsABareParentEntry: an unknown parent trace session
// gets a bare entry so its runs can be minted. It holds no key, so nothing
// resolves to it by mistake, and the parent ID is kept, never re-minted.
func TestSpawnedRunIDMintsABareParentEntry(t *testing.T) {
	r := New()
	parentID := mustV7(t)

	run, err := r.SpawnedRunID(parentID, spawnedRunKey)
	if err != nil {
		t.Fatalf("SpawnedRunID: %v", err)
	}

	// No key points at the bare entry: the child's harness key is unknown,
	// and a fresh ks_ token mints its own session.
	if _, ok := r.Lookup(Request{HarnessKind: "claude", HarnessSessionID: "sess-pi-child"}); ok {
		t.Fatal("the bare parent entry answered a harness key")
	}
	if sdk := mustResolve(t, r, Request{KSToken: "ks_sdk"}); sdk.TraceSessionID == parentID {
		t.Fatal("the bare parent entry captured a ks token")
	}
	if got, err := r.RunID(parentID, spawnedRunKey); err != nil || got != run {
		t.Fatalf("RunID after mint = %s, %v; want %s", got, err, run)
	}
}

// TestRestartKeepsSpawnedRuns: the spawned run map is persisted, so a
// restart keeps the run a spawned harness's records share.
func TestRestartKeepsSpawnedRuns(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	r := mustOpen(t, dir, c)
	parent := mustResolve(t, r, Request{KSToken: "ks_sdk"})
	run, err := r.SpawnedRunID(parent.TraceSessionID, spawnedRunKey)
	if err != nil {
		t.Fatalf("SpawnedRunID: %v", err)
	}
	unknown := mustV7(t)
	run2, err := r.SpawnedRunID(unknown, spawnedRunKey)
	if err != nil {
		t.Fatalf("SpawnedRunID unknown parent: %v", err)
	}
	mustClose(t, r)

	r2 := mustOpen(t, dir, c)
	for _, tc := range []struct {
		parent uuid.UUID
		want   uuid.UUID
	}{{parent.TraceSessionID, run}, {unknown, run2}} {
		if got, err := r2.SpawnedRunID(tc.parent, spawnedRunKey); err != nil || got != tc.want {
			t.Fatalf("after restart SpawnedRunID(%s) = %s, %v; want %s", tc.parent, got, err, tc.want)
		}
	}
}

// TestSpawnedRunIDDoesNotMoveTheKSToken (eng spec spawned-harness-subagent
// §11): a child inherits the parent's KEI_SESSION_ID. The spawned path never
// resolves a key, so the token stays where it was and the child's harness
// key is never mapped.
func TestSpawnedRunIDDoesNotMoveTheKSToken(t *testing.T) {
	r := New()
	parent := mustResolve(t, r, Request{KSToken: "ks_sdk"})
	childRunKey := spawnedRunKey

	if _, err := r.SpawnedRunID(parent.TraceSessionID, childRunKey); err != nil {
		t.Fatalf("SpawnedRunID: %v", err)
	}

	if got := mustResolve(t, r, Request{KSToken: "ks_sdk"}); got != parent {
		t.Fatalf("Resolve(ks_sdk) = %+v after a spawned run, want %+v", got, parent)
	}
	if _, ok := r.Lookup(Request{HarnessKind: "pi", HarnessSessionID: "sess-pi-child"}); ok {
		t.Fatal("the spawned path mapped the child's harness key")
	}
	if child := mustResolve(t, r, Request{HarnessKind: "pi", HarnessSessionID: "sess-pi-child"}); child.TraceSessionID == parent.TraceSessionID {
		t.Fatal("Resolve of the child's harness key joined the parent session")
	}
}

// TestSpawnedEntryFollowsTheSessionTTL: a spawned run's bare parent entry
// expires with the session map's TTL, like every other entry, so a map left
// by an SDK session does not grow forever.
func TestSpawnedEntryFollowsTheSessionTTL(t *testing.T) {
	dir := t.TempDir()
	c := newClock()
	r := mustOpen(t, dir, c)
	parentID := mustV7(t)
	run, err := r.SpawnedRunID(parentID, spawnedRunKey)
	if err != nil {
		t.Fatalf("SpawnedRunID: %v", err)
	}
	mustClose(t, r)

	c.set(c.now().Add(31 * day))
	r2 := mustOpen(t, dir, c)
	if got, err := r2.SpawnedRunID(parentID, spawnedRunKey); err != nil || got == run {
		t.Fatalf("SpawnedRunID after the TTL = %s, %v; want a fresh run (expired entry)", got, err)
	}
}
