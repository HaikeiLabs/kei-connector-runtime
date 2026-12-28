package sessionid

import (
	"errors"
	"fmt"
	"testing"

	"github.com/google/uuid"
)

// Promise: a session lives for its time to live after its last use, and the
// map has a fixed size.

func TestEveryUseKeepsASession(t *testing.T) {
	for name, use := range map[string]func(*Resolver, uuid.UUID) error{
		"its token":        func(r *Resolver, _ uuid.UUID) error { _, err := r.Resolve(sdkReq); return err },
		"a run":            func(r *Resolver, id uuid.UUID) error { _, err := r.RunID(id, RootRun); return err },
		"a spawned worker": func(r *Resolver, id uuid.UUID) error { _, err := r.SpawnedRunID(id, RootRun); return err },
	} {
		t.Run(name, func(t *testing.T) {
			c := newClock()
			r := mustOpen(t, t.TempDir(), c)
			sdk := mustResolve(t, r, sdkReq).TraceSessionID
			c.set(c.now().Add(29 * day))
			if err := use(r, sdk); err != nil {
				t.Fatal(err)
			}
			c.set(c.now().Add(29 * day))
			wantID(t, r, "58 days later, with a use between", sdkReq, sdk)
		})
	}
}

func TestExpiredSessionsLeaveTheMemory(t *testing.T) {
	c := newClock()
	r := mustOpen(t, t.TempDir(), c)
	mustResolve(t, r, reqA)
	c.set(c.now().Add(31 * day))
	if err := r.Save(); err != nil {
		t.Fatal(err)
	}
	if len(r.sessions)+len(r.harness)+len(r.ks) != 0 {
		t.Errorf("%d sessions, %d names and %d tokens are left", len(r.sessions), len(r.harness), len(r.ks))
	}
}

// Exactly 5,000 saved sessions stay, and 100 process ID sessions beside them.
func TestLimitsExactly(t *testing.T) {
	r := New()
	want := func(when string, oldest uuid.UUID, kept bool) {
		t.Helper()
		r.prune(r.now())
		if _, ok := r.sessions[oldest]; ok != kept || len(r.sessions) != 5100 {
			t.Fatalf("%s: %d sessions, the oldest is there: %v; want 5100 and %v", when, len(r.sessions), ok, kept)
		}
	}
	saved := mustResolve(t, r, harnessReq("s0")).TraceSessionID
	for i := 1; i < 5000; i++ {
		mustResolve(t, r, harnessReq(fmt.Sprint("s", i)))
	}
	pid := mustResolve(t, r, pidReq(0)).TraceSessionID
	for i := 1; i < 100; i++ {
		mustResolve(t, r, pidReq(i))
	}
	want("at both limits", saved, true)
	want("at both limits", pid, true)
	mustResolve(t, r, pidReq(100))
	want("one process ID session more", pid, false)
	mustResolve(t, r, harnessReq("s5000"))
	want("one session more", saved, false)
}

func TestProcessIDLimitHoldsAlone(t *testing.T) {
	r := New()
	for i := range 101 {
		mustResolve(t, r, pidReq(i))
	}
	r.prune(r.now())
	if len(r.sessions) != 100 {
		t.Errorf("%d sessions kept, want 100", len(r.sessions))
	}
}

func TestSpawnedRunWithoutAKeyOrParentAddsNothing(t *testing.T) {
	r := New()
	if _, err := r.SpawnedRunID(mustV7(t), ""); !errors.Is(err, ErrNoRunKey) {
		t.Errorf("no key: %v", err)
	}
	if _, err := r.SpawnedRunID(uuid.Nil, "x"); !errors.Is(err, ErrUnknownSession) {
		t.Errorf("no parent: %v", err)
	}
	if len(r.sessions) != 0 {
		t.Errorf("%d sessions were added", len(r.sessions))
	}
}
