package sessionid

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

const sharedToken = "ks_shared"

var (
	sdkReq = Request{KSToken: sharedToken}
	reqA   = Request{HarnessKind: "claude", HarnessSessionID: "a", KSToken: sharedToken}
	reqB   = Request{HarnessKind: "codex", HarnessSessionID: "b", KSToken: sharedToken}
	reqPID = Request{HarnessKind: "claude", HarnessSessionID: "4242", KSToken: sharedToken, PIDFallback: true}
)

func removeState(t *testing.T, dir string) {
	t.Helper()
	if err := os.Remove(filepath.Join(dir, FileName)); err != nil {
		t.Fatal(err)
	}
}

// The three ways in which a second harness session could take over a trace
// session that belongs to the first one.
func TestHarnessSessionDoesNotTakeOverAnAnsweredID(t *testing.T) {
	t.Run("two state directories", func(t *testing.T) {
		c, clk := newTestCatalog(), newClock()
		one, two := mustOpen(t, t.TempDir(), clk), mustOpen(t, t.TempDir(), clk)
		c.send(t, one, sdkReq)
		c.send(t, one, reqA)
		c.send(t, two, sdkReq) // answered with A's trace session
		c.send(t, two, reqB)
		c.wantApart(t)
	})
	t.Run("the state file is lost", func(t *testing.T) {
		c, clk, dir := newTestCatalog(), newClock(), t.TempDir()
		r := mustOpen(t, dir, clk)
		c.send(t, r, sdkReq)
		c.send(t, r, reqA)
		mustClose(t, r)
		removeState(t, dir)
		r = mustOpen(t, dir, clk)
		c.send(t, r, sdkReq)
		c.send(t, r, reqB)
		c.wantApart(t)
	})
	t.Run("a restart after a session known by its process ID", func(t *testing.T) {
		c, clk, dir := newTestCatalog(), newClock(), t.TempDir()
		r := mustOpen(t, dir, clk)
		c.send(t, r, sdkReq)
		sdk := mustResolve(t, r, sdkReq).TraceSessionID
		pid := mustResolve(t, r, reqPID).TraceSessionID
		c.send(t, r, sdkReq) // sent with the process ID session's ID: now an alias
		// The process ID session is answered with the SDK session's trace.
		c.owns[sessionName{reqPID.HarnessKind, reqPID.HarnessSessionID}] = sdk
		c.ownedBy[sdk] = sessionName{reqPID.HarnessKind, reqPID.HarnessSessionID}
		answer(r, reqPID, pid, sdk)
		mustClose(t, r)
		r = mustOpen(t, dir, clk)
		c.send(t, r, reqB)
		c.wantApart(t)
	})
}

// stateDir is one state directory, held in memory, and the process that owns
// it. The process has no background writer: it writes when a step says so, and
// when Resolve itself waits for a write.
type stateDir struct {
	file     []byte // nil: no file
	ttl      time.Duration
	clk      *clock
	r        *Resolver
	readOnly bool
}

var errReadOnly = errors.New("read-only file system")

func newStateDir(clk *clock) *stateDir {
	d := &stateDir{ttl: day, clk: clk}
	d.start()
	return d
}

// start starts a process on the file as it is. The earlier process does not
// save first: that is a crash.
func (d *stateDir) start() {
	r := New()
	r.path, r.ttl, r.now = "in memory", d.ttl, d.clk.now
	r.write = func(_ string, data []byte) error {
		if d.readOnly {
			return errReadOnly
		}
		if d.r == r { // a process that crashed writes no more
			d.file = data
		}
		return nil
	}
	if d.file != nil {
		r.readMap(d.file)
	}
	d.r = r
}

// save is the background writer's turn.
func (d *stateDir) save() { _ = d.r.Save() }

// oldFileMap is the file as releases up to 0.23.0 read and write it.
type oldFileMap struct {
	Version  int `json:"version"`
	Sessions []struct {
		TraceSessionID   uuid.UUID            `json:"trace_session_id"`
		Kind             string               `json:"kind"`
		HarnessSessionID string               `json:"harness_session_id"`
		Source           string               `json:"source"`
		LastUsed         time.Time            `json:"last_used"`
		KSKeys           []string             `json:"ks_keys,omitempty"`
		Runs             map[string]uuid.UUID `json:"runs,omitempty"`
	} `json:"sessions"`
}

// throughOldRuntime returns the file as an earlier release writes it back: with
// only the fields it knows.
func throughOldRuntime(t testing.TB, file []byte) []byte {
	t.Helper()
	var m oldFileMap
	if err := json.Unmarshal(file, &m); err != nil {
		t.Fatalf("an earlier release cannot read the file: %v", err)
	}
	if m.Version != 1 {
		t.Fatalf("version %d: an earlier release ignores the file", m.Version)
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// faults are what can happen to a state directory between two records.
var faults = []struct {
	name string
	do   func(t testing.TB, d *stateDir)
}{
	{"nothing", func(testing.TB, *stateDir) {}},
	{"clean restart", func(_ testing.TB, d *stateDir) { d.save(); d.start() }},
	{"crash", func(_ testing.TB, d *stateDir) { d.start() }},
	{"saved, then crash later", func(_ testing.TB, d *stateDir) { d.save() }},
	{"file lost", func(_ testing.TB, d *stateDir) { d.file = nil; d.start() }},
	{"file damaged", func(_ testing.TB, d *stateDir) { d.save(); d.file = d.file[:len(d.file)/2]; d.start() }},
	{"saved, then read-only", func(_ testing.TB, d *stateDir) { d.save(); d.readOnly = true }},
	{"back to an older runtime and forward again", func(t testing.TB, d *stateDir) {
		d.save()
		d.file = throughOldRuntime(t, d.file)
		d.start()
	}},
}

// everyPlan is set in the nightly run. Otherwise every 29th plan runs.
var everyPlan = os.Getenv("KEI_SESSION_PLANS") == "all"

// TestEveryOrderKeepsHarnessSessionsApart sends the records of an SDK session
// and two harness sessions with one token, twice. Both rounds have every order
// and every choice between two state directories. After one of the first three
// steps something happens to both directories, and between the rounds both
// processes crash. The answers arrive at once or at the end of a round.
func TestEveryOrderKeepsHarnessSessionsApart(t *testing.T) {
	reqs := []Request{sdkReq, reqA, reqB}
	orders := [][]int{{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}}
	const rounds = 6 * 8 // an order, and a directory for each session
	stride := 29
	if everyPlan {
		stride = 1
	}
	n, ran := 0, 0
	for _, fault := range faults {
		for first := range rounds {
			for second := range rounds {
				for after := range 3 {
					for _, late := range []bool{false, true} {
						if n++; n%stride != 0 {
							continue
						}
						ran++
						c, clk := newTestCatalog(), newClock()
						dirs := []*stateDir{newStateDir(clk), newStateDir(clk)}
						for round, plan := range []int{first, second} {
							var answers []func()
							for i, s := range orders[plan/8] {
								d, req := dirs[plan>>s&1], reqs[s]
								sent := mustResolve(t, d.r, req).TraceSessionID
								kept := c.record(req, sent)
								if answers = append(answers, func() { answer(d.r, req, sent, kept) }); !late {
									answers[len(answers)-1]()
								}
								if round == 0 && i == after {
									for _, d := range dirs {
										fault.do(t, d)
									}
								}
							}
							if late {
								for _, f := range answers {
									f()
								}
							}
							for _, d := range dirs {
								d.start()
							}
						}
						if len(c.shared) > 0 {
							t.Fatalf("%s after step %d, orders %v and %v, directories %03b and %03b, late answers %v:\nharness sessions %v were sent with another one's trace session",
								fault.name, after, orders[first/8], orders[second/8], first%8, second%8, late, c.shared)
						}
					}
				}
			}
		}
	}
	t.Logf("%d of %d plans", ran, n)
}

// The first harness session still takes over the ID the SDK session was given,
// also after a clean restart.
func TestHarnessSessionTakesOverAMintedID(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			c, clk, dir := newTestCatalog(), newClock(), t.TempDir()
			r := mustOpen(t, dir, clk)
			sdk := c.send(t, r, sdkReq)
			if restart {
				mustClose(t, r)
				r = mustOpen(t, dir, clk)
			}
			if got := c.send(t, r, reqA); got != sdk {
				t.Errorf("harness session A has %s, want the SDK session's %s", got, sdk)
			}
			if got := c.send(t, r, reqB); got == sdk {
				t.Errorf("harness session B has the trace session of A")
			}
			wantID(t, r, "token", sdkReq, sdk)
			c.wantApart(t)
		})
	}
}

// A file from an earlier release has no mark, so its IDs are not taken over.
// An earlier release reads a new file, and drops the mark when it writes.
func TestMarkAcrossReleases(t *testing.T) {
	c, clk := newTestCatalog(), newClock()
	d := newStateDir(clk)
	sdk := c.send(t, d.r, sdkReq)
	run, err := d.r.RunID(sdk, RootRun)
	if err != nil {
		t.Fatal(err)
	}
	d.save()
	if !json.Valid(d.file) || !strings.Contains(string(d.file), `"version":1`) || !strings.Contains(string(d.file), `"minted_here":true`) {
		t.Fatalf("file = %s, want version 1 with the mark", d.file)
	}
	old := throughOldRuntime(t, d.file)
	var m oldFileMap
	if err := json.Unmarshal(old, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Sessions) != 1 || m.Sessions[0].TraceSessionID != sdk || m.Sessions[0].Source != SourceKS ||
		len(m.Sessions[0].KSKeys) != 1 || m.Sessions[0].Runs[RootRun] != run {
		t.Errorf("an earlier release reads %+v", m)
	}
	d.file = old
	d.start()
	if got := mustResolve(t, d.r, sdkReq).TraceSessionID; got != sdk {
		t.Errorf("the SDK session has %s after the upgrade, want %s", got, sdk)
	}
	if got := c.send(t, d.r, reqA); got == sdk {
		t.Error("a harness session took over an ID from a file without the mark")
	}
	c.wantApart(t)
}

// A takeover is used only once the file no longer offers the ID. Otherwise a
// restart could give it to a second harness session.
func TestTakeoverIsSavedBeforeItIsUsed(t *testing.T) {
	c, clk := newTestCatalog(), newClock()
	d := newStateDir(clk)
	sdk := c.send(t, d.r, sdkReq)
	d.save()
	if got := c.send(t, d.r, reqA); got != sdk {
		t.Fatalf("harness session A has %s, want %s", got, sdk)
	}
	d.start() // a crash before the next write
	wantID(t, d.r, "harness session A after the crash", reqA, sdk)
	wantID(t, d.r, "token after the crash", sdkReq, sdk)
	if got := c.send(t, d.r, reqB); got == sdk {
		t.Error("harness session B took over the ID after the crash")
	}
	c.wantApart(t)
}

// An answer can move the SDK session's root run to another session. The file
// must no longer offer the SDK session's ID by then, or a harness session could
// take it over after a crash, with a root run that the other session has.
func TestAnswerIsSavedBeforeItIsUsed(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("read-only %v", readOnly), func(t *testing.T) {
			clk := newClock()
			d := newStateDir(clk)
			sdk := mustResolve(t, d.r, sdkReq).TraceSessionID
			if _, err := d.r.RunID(sdk, RootRun); err != nil {
				t.Fatal(err)
			}
			d.save()
			d.readOnly = readOnly
			ofA := newV7()
			if used := d.r.AdoptSDKSession(sdk, ofA); used == readOnly {
				t.Errorf("the answer was used: %v", used)
			}
			a := Request{HarnessKind: "claude", HarnessSessionID: "a"}
			d.r.AdoptSession(mustResolve(t, d.r, a).TraceSessionID, ofA)
			rootA, err := d.r.RunID(mustResolve(t, d.r, a).TraceSessionID, RootRun)
			if err != nil {
				t.Fatal(err)
			}
			d.start() // a crash before the next write
			b := mustResolve(t, d.r, reqB).TraceSessionID
			if rootB, err := d.r.RunID(b, RootRun); err != nil || rootB == rootA {
				t.Errorf("harness session B has the root run %s of A (%v)", rootB, err)
			}
		})
	}
}

func TestNoTakeoverWhenTheFileCannotBeSaved(t *testing.T) {
	c, clk := newTestCatalog(), newClock()
	d := newStateDir(clk)
	sdk := c.send(t, d.r, sdkReq)
	d.save()
	d.readOnly = true
	a := c.send(t, d.r, reqA)
	if a == sdk {
		t.Error("harness session A took over an ID that the file still offers")
	}
	if !errors.Is(d.r.Err(), errReadOnly) {
		t.Errorf("Err() = %v, want the write error", d.r.Err())
	}
	wantID(t, d.r, "harness session A again", reqA, a)
	wantID(t, d.r, "token", sdkReq, a)
	d.readOnly = false
	d.start()
	c.send(t, d.r, reqB)
	c.wantApart(t)
}

// A process beside the owner of the file has only a copy of it.
func TestLoadTakesOverNoSessionOfTheFile(t *testing.T) {
	c, clk, dir := newTestCatalog(), newClock(), t.TempDir()
	owner := mustOpen(t, dir, clk)
	sdk := c.send(t, owner, sdkReq)
	if err := owner.Save(); err != nil {
		t.Fatal(err)
	}
	beside, err := Load(dir, 30*day, clk.now)
	if err != nil {
		t.Fatal(err)
	}
	wantID(t, beside, "token", sdkReq, sdk)
	c.send(t, beside, reqA)
	c.send(t, owner, reqB)
	c.wantApart(t)
}

// A taken-over session keeps its runs: the root run the SDK was given, its
// subagents, and the run of a harness that the SDK spawned.
func TestTakeoverKeepsTheRuns(t *testing.T) {
	clk := newClock()
	d := newStateDir(clk)
	sdk := mustResolve(t, d.r, sdkReq).TraceSessionID
	runs := map[string]uuid.UUID{}
	for _, key := range []string{RootRun, "spawned:x"} {
		id, err := d.r.SpawnedRunID(sdk, key)
		if err != nil {
			t.Fatal(err)
		}
		runs[key] = id
	}
	// The spawned harness inherits the token, but its records name the parent
	// session, so they take nothing over.
	if got := mustResolve(t, d.r, reqA).TraceSessionID; got != sdk {
		t.Fatalf("harness session A has %s, want %s", got, sdk)
	}
	sub, err := d.r.RunID(sdk, "subagent-1")
	if err != nil {
		t.Fatal(err)
	}
	runs["subagent-1"] = sub
	b := mustResolve(t, d.r, reqB).TraceSessionID
	check := func(when string) {
		t.Helper()
		for key, want := range runs {
			if got, ok := d.r.LookupRun(sdk, key); !ok || got != want {
				t.Errorf("%s: run %q = %s, want %s", when, key, got, want)
			}
		}
		if root, err := d.r.RunID(b, RootRun); err != nil || root == runs[RootRun] {
			t.Errorf("%s: harness session B has the root run %s of A (%v)", when, root, err)
		}
	}
	check("before the restart")
	d.save()
	d.start()
	check("after the restart")
}

// Expiry counts from the last use, also for a session that was taken over.
// After it, nothing of the session is taken over again.
func TestTakenOverSessionExpires(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprintf("restart %v", restart), func(t *testing.T) {
			c, clk := newTestCatalog(), newClock()
			d := newStateDir(clk)
			sdk := c.send(t, d.r, sdkReq)
			clk.set(clk.now().Add(day)) // the last moment
			if got := c.send(t, d.r, reqA); got != sdk {
				t.Fatalf("A has %s just before the expiry, want %s", got, sdk)
			}
			clk.set(clk.now().Add(day))
			wantID(t, d.r, "A one day after the takeover", reqA, sdk)
			clk.set(clk.now().Add(day + time.Nanosecond))
			if restart {
				d.save()
				d.start()
			}
			if got := c.send(t, d.r, reqB); got == sdk {
				t.Error("B has the expired ID")
			}
			c.send(t, d.r, reqA)
			wantID(t, d.r, "A after the answer", reqA, sdk)
			c.wantApart(t)
		})
	}
	t.Run("the SDK session expired first", func(t *testing.T) {
		c, clk := newTestCatalog(), newClock()
		d := newStateDir(clk)
		sdk := c.send(t, d.r, sdkReq)
		clk.set(clk.now().Add(day + time.Nanosecond))
		if got := c.send(t, d.r, reqA); got == sdk {
			t.Error("A took over an expired session")
		}
		c.wantApart(t)
	})
}

// Above the limit a session that was taken over is dropped like any other.
func TestTakenOverSessionAtTheLimit(t *testing.T) {
	for _, used := range []bool{false, true} {
		t.Run(fmt.Sprintf("used again %v", used), func(t *testing.T) {
			c, clk := newTestCatalog(), newClock()
			d := newStateDir(clk)
			sdk := c.send(t, d.r, sdkReq)
			c.send(t, d.r, reqA)
			for i := range MaxSessions {
				mustResolve(t, d.r, harnessReq(fmt.Sprintf("other-%d", i)))
			}
			if used {
				mustResolve(t, d.r, reqA)
			}
			d.save()
			d.start()
			if n := len(d.r.sessions); n != MaxSessions {
				t.Errorf("%d sessions, want %d", n, MaxSessions)
			}
			if _, kept := d.r.Lookup(reqA); kept != used {
				t.Errorf("A is in the map: %v, want %v", kept, used)
			}
			c.send(t, d.r, reqB)
			c.send(t, d.r, reqA)
			wantID(t, d.r, "A", reqA, sdk)
			c.wantApart(t)
		})
	}
}

// A mark is believed only on an entry that this runtime could have written.
func TestDamagedEntriesAreNotTakenOver(t *testing.T) {
	const id, other = "019ad750-0000-7000-8000-000000000001", "019ad750-0000-7000-8000-000000000002"
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(sharedToken)))
	entry := func(id, kind, name, source, keys string) string {
		return fmt.Sprintf(`{"trace_session_id":%q,"kind":%q,"harness_session_id":%q,"source":%q,"last_used":"2026-12-01T00:00:00Z","ks_keys":[%s],"minted_here":true}`, id, kind, name, source, keys)
	}
	ref, quoted := KSRef(sharedToken), `"`+key+`"`
	for _, tc := range []struct {
		name, sessions string
		take           bool
	}{
		{"as written", entry(id, "custom", ref, SourceKS, quoted), true},
		{"another token's name", entry(id, "custom", "ks:00", SourceKS, quoted), false},
		{"a harness kind", entry(id, "claude", ref, SourceKS, quoted), false},
		{"two tokens", entry(id, "custom", ref, SourceKS, quoted+`,"`+strings.Repeat("0", 64)+`"`), false},
		{"a harness session", entry(id, "custom", ref, SourceHarness, quoted), false},
		{"a parent session", entry(id, "custom", ref, SourceParent, quoted), false},
		{"one ID twice", entry(id, "custom", ref, SourceKS, quoted) + "," + entry(id, "claude", "x", SourceHarness, ""), false},
		{"one ID twice, the other way round", entry(id, "claude", "x", SourceHarness, "") + "," + entry(id, "custom", ref, SourceKS, quoted), false},
		{"another ID in the file", entry(id, "custom", ref, SourceKS, quoted) + "," + entry(other, "claude", "x", SourceHarness, ""), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newStateDir(newClock())
			d.file = []byte(`{"version":1,"sessions":[` + tc.sessions + `]}`)
			d.start()
			if got := mustResolve(t, d.r, reqA).TraceSessionID.String() == id; got != tc.take {
				t.Errorf("taken over: %v, want %v", got, tc.take)
			}
		})
	}
}
