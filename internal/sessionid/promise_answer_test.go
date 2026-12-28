package sessionid

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Promise: an answer changes only the session it is about, and is used only
// once the file no longer offers an ID that the answer names.

// Harness session A is answered with the ID of an SDK session that was made
// here. The ID is A's then, so after a crash the file must not offer it to B.
func TestHarnessAnswerIsSavedBeforeItIsUsed(t *testing.T) {
	for _, readOnly := range []bool{false, true} {
		t.Run(fmt.Sprintf("read-only %v", readOnly), func(t *testing.T) {
			d := newStateDir(newClock())
			sdk := mustResolve(t, d.r, sdkReq).TraceSessionID
			a := mustResolve(t, d.r, Request{HarnessKind: "claude", HarnessSessionID: "a"}).TraceSessionID
			d.save()
			d.readOnly = readOnly
			used := d.r.AdoptSession(a, sdk)
			if used == readOnly {
				t.Errorf("the answer was used: %v", used)
			}
			d.start() // a crash before the next write
			if b := mustResolve(t, d.r, reqB).TraceSessionID; used && b == sdk {
				t.Error("harness session B took over the ID that A was answered with")
			}
		})
	}
}

// Only an answer about an ID that the file offers has to wait for the file.
func TestAnswerThatNeedsNoWriteIsUsedAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		do   func(t *testing.T, r *Resolver) (submitted, canonical uuid.UUID)
	}{
		{"two harness sessions", func(t *testing.T, r *Resolver) (uuid.UUID, uuid.UUID) {
			return mustResolve(t, r, harnessReq("a")).TraceSessionID, mustResolve(t, r, harnessReq("b")).TraceSessionID
		}},
		{"after a takeover", func(t *testing.T, r *Resolver) (uuid.UUID, uuid.UUID) {
			mustResolve(t, r, sdkReq)
			return mustResolve(t, r, reqA).TraceSessionID, mustV7(t)
		}},
		{"after an answer", func(t *testing.T, r *Resolver) (uuid.UUID, uuid.UUID) {
			sdk, first := mustResolve(t, r, sdkReq).TraceSessionID, mustV7(t)
			if !r.AdoptSDKSession(sdk, first) {
				t.Fatal("the first answer was refused")
			}
			return first, mustV7(t)
		}},
		{"after a merge", func(t *testing.T, r *Resolver) (uuid.UUID, uuid.UUID) {
			a, sdk := mustResolve(t, r, harnessReq("a")).TraceSessionID, mustResolve(t, r, sdkReq).TraceSessionID
			if !r.AdoptSession(a, sdk) {
				t.Fatal("the first answer was refused")
			}
			return sdk, mustV7(t)
		}},
		{"after an answer that was not about its session", func(t *testing.T, r *Resolver) (uuid.UUID, uuid.UUID) {
			a, sdk := mustResolve(t, r, harnessReq("a")).TraceSessionID, mustResolve(t, r, sdkReq).TraceSessionID
			if r.AdoptSDKSession(a, sdk) {
				t.Fatal("an answer to an SDK record moved a harness session")
			}
			return sdk, mustV7(t)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var broken atomic.Bool
			r := openWithWriter(t, t.TempDir(), func(string, []byte) error {
				if broken.Load() {
					return errReadOnly
				}
				return nil
			})
			defer func() { _ = r.Close() }()
			submitted, canonical := tc.do(t, r)
			broken.Store(true)
			if !r.AdoptSession(submitted, canonical) {
				t.Error("the answer was refused")
			}
		})
	}
}

func TestAnswerMovesNoOtherSession(t *testing.T) {
	r := New()
	other := Request{HarnessKind: "codex", HarnessSessionID: "other", KSToken: "ks_other"}
	o, a := mustResolve(t, r, other), mustResolve(t, r, reqA)
	r.AdoptSession(a.TraceSessionID, mustV7(t))
	wantID(t, r, "another harness session", other, o.TraceSessionID)
	wantID(t, r, "another token", Request{KSToken: "ks_other"}, o.TraceSessionID)
}

func TestSDKAnswerThatSaysNothingNew(t *testing.T) {
	r := New()
	sdk := mustResolve(t, r, sdkReq).TraceSessionID
	run, err := r.RunID(sdk, RootRun)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{sdk, uuid.Nil} {
		if r.AdoptSDKSession(sdk, id) {
			t.Errorf("the session answer %s changed something", id)
		}
	}
	for _, id := range []uuid.UUID{run, uuid.Nil} {
		if r.AdoptSDKRun(run, id) {
			t.Errorf("the run answer %s changed something", id)
		}
	}
	wantID(t, r, "SDK session", sdkReq, sdk)
	if got, ok := r.LookupRun(sdk, RootRun); !ok || got != run {
		t.Errorf("root run = %s, want %s", got, run)
	}
}

// When an answer makes one session of two, the result has the later use, the
// name of the one that stays, and the runs of both.
func TestMergeKeepsTheLaterUseAndTheRuns(t *testing.T) {
	c := newClock()
	r := mustOpen(t, t.TempDir(), c)
	merge := func(from, into Session) *entry {
		t.Helper()
		if !r.AdoptSession(from.TraceSessionID, into.TraceSessionID) {
			t.Fatal("the answer was refused")
		}
		return r.sessions[into.TraceSessionID]
	}

	older := mustResolve(t, r, harnessReq("older"))
	c.set(c.now().Add(time.Hour))
	newer := mustResolve(t, r, harnessReq("newer"))
	run, err := r.RunID(newer.TraceSessionID, RootRun)
	if err != nil {
		t.Fatal(err)
	}
	used := r.sessions[newer.TraceSessionID].used
	if e := merge(newer, older); e.used != used || !e.lastUsed.Equal(c.now()) {
		t.Errorf("newer into older: use %d at %v, want %d at %v", e.used, e.lastUsed, used, c.now())
	}
	if got, ok := r.LookupRun(older.TraceSessionID, RootRun); !ok || got != run {
		t.Errorf("newer into older: root run = %s, want %s", got, run)
	}

	older = mustResolve(t, r, harnessReq("older 2"))
	c.set(c.now().Add(time.Hour))
	newer = mustResolve(t, r, harnessReq("newer 2"))
	used = r.sessions[newer.TraceSessionID].used
	e := merge(older, newer)
	if e.used != used || !e.lastUsed.Equal(c.now()) {
		t.Errorf("older into newer: use %d at %v, want %d at %v", e.used, e.lastUsed, used, c.now())
	}
	if e.session.HarnessSessionID != "newer 2" {
		t.Errorf("older into newer: the session is now called %q", e.session.HarnessSessionID)
	}
}
