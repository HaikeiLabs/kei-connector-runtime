package sessionid

import (
	"bytes"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Promise: the first new harness session takes over the ID of the SDK session
// with its token, once. Nothing else takes it over.

// waitForFile waits until the background writer has nothing left to do.
func waitForFile(t *testing.T, r *Resolver) {
	t.Helper()
	eventually(t, "the background writer", func() bool {
		r.mu.Lock()
		seq := r.seq
		r.mu.Unlock()
		r.writeMu.Lock()
		defer r.writeMu.Unlock()
		return seq > 0 && r.written == seq && len(r.wake) == 0
	})
}

// inFile reports what a process beside the owner of dir reads for req.
func inFile(t *testing.T, dir string, c *clock, req Request) (Session, bool) {
	t.Helper()
	r, err := Load(dir, 30*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	return r.Lookup(req)
}

func TestKnownHarnessSessionKeepsItsOwnID(t *testing.T) {
	r := New()
	a := mustResolve(t, r, Request{HarnessKind: reqA.HarnessKind, HarnessSessionID: reqA.HarnessSessionID})
	sdk := mustResolve(t, r, sdkReq)
	wantID(t, r, "known harness session with a new token", reqA, a.TraceSessionID)
	wantID(t, r, "the token, which is its own now", sdkReq, a.TraceSessionID)
	if sdk.TraceSessionID == a.TraceSessionID {
		t.Fatal("the SDK session had the harness session's ID from the start")
	}
}

func TestProcessIDSessionDoesNotTakeOver(t *testing.T) {
	r := New()
	sdk := mustResolve(t, r, sdkReq)
	if got := mustResolve(t, r, reqPID); got.TraceSessionID == sdk.TraceSessionID || got.Source != SourcePIDFallback {
		t.Errorf("process ID session = %+v, want its own ID", got)
	}
}

func TestExpiredSDKSessionIsNotTakenOver(t *testing.T) {
	c := newClock()
	r := mustOpen(t, t.TempDir(), c)
	sdk := mustResolve(t, r, sdkReq)
	c.set(c.now().Add(30*day + time.Minute))
	if a := mustResolve(t, r, reqA); a.TraceSessionID == sdk.TraceSessionID {
		t.Error("harness session A took over an expired session")
	}
}

func TestTakeoverKeepsTheRootRun(t *testing.T) {
	r := New()
	run, err := r.RunID(mustResolve(t, r, sdkReq).TraceSessionID, RootRun)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := r.RunID(mustResolve(t, r, reqA).TraceSessionID, RootRun); err != nil || got != run {
		t.Errorf("root run = %s (%v), want %s", got, err, run)
	}
}

func TestTakeoverIsAUse(t *testing.T) {
	c := newClock()
	r := mustOpen(t, t.TempDir(), c)
	sdk := mustResolve(t, r, sdkReq)
	c.set(c.now().Add(30*day - time.Minute))
	mustResolve(t, r, reqA)
	c.set(c.now().Add(2 * time.Minute))
	wantID(t, r, "just after the SDK's own use expired", reqA, sdk.TraceSessionID)
}

// The use is already in the first write that has the takeover. After a crash
// the ID then lives as long as any other.
func TestTakeoverInTheFileIsAUse(t *testing.T) {
	c := newClock()
	var mu sync.Mutex
	var first []byte
	r, err := openWith(t.TempDir(), 30*day, c.now, func(_ string, data []byte) error {
		mu.Lock()
		defer mu.Unlock()
		if first == nil && bytes.Contains(data, []byte(`"harness_session_id":"a"`)) {
			first = bytes.Clone(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	sdk := mustResolve(t, r, sdkReq)
	c.set(c.now().Add(20 * day))
	mustResolve(t, r, reqA)

	mu.Lock()
	defer mu.Unlock()
	d := newStateDir(c)
	d.ttl, d.file = 30*day, first
	d.start()
	c.set(c.now().Add(20 * day))
	wantID(t, d.r, "20 days after the takeover", reqA, sdk.TraceSessionID)
}

func TestTakeoverSurvivesRestarts(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	sdk := mustResolve(t, r, sdkReq)
	mustClose(t, r)
	r = mustOpen(t, dir, c)
	wantID(t, r, "harness session A, first seen after a restart", reqA, sdk.TraceSessionID)
	mustClose(t, r)
	r = mustOpen(t, dir, c)
	if b := mustResolve(t, r, reqB); b.TraceSessionID == sdk.TraceSessionID {
		t.Error("harness session B took over the same ID after a second restart")
	}
}

func TestTakeoverIsSavedWithoutClose(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	sdk := mustResolve(t, r, sdkReq)
	mustResolve(t, r, reqA)
	if got, ok := inFile(t, dir, c, reqA); !ok || got.TraceSessionID != sdk.TraceSessionID {
		t.Errorf("the file has %+v, %v for harness session A, want %s", got, ok, sdk.TraceSessionID)
	}
}

// Harness session B waits while A takes over, and then gets an ID of its own.
// That one must be saved too.
func TestSessionThatWaitedForATakeoverIsSaved(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	var hold atomic.Bool
	inWrite, release := make(chan struct{}, 99), make(chan struct{})
	r := openWithWriter(t, dir, func(path string, data []byte) error {
		if hold.Load() {
			inWrite <- struct{}{}
			<-release
		}
		return writeAtomic(path, data)
	})
	defer func() { _ = r.Close() }()
	mustResolve(t, r, sdkReq)
	waitForFile(t, r)
	hold.Store(true)
	ids := make(chan Session, 2)
	resolve := func(req Request) { s, _ := r.Resolve(req); ids <- s }
	go resolve(reqA)
	<-inWrite
	go resolve(reqB)
	time.Sleep(30 * time.Millisecond) // B is waiting for A
	close(release)
	if x, y := <-ids, <-ids; x.TraceSessionID == y.TraceSessionID {
		t.Error("harness sessions A and B have one ID")
	}
	eventually(t, "harness session B in the file", func() bool { _, ok := inFile(t, dir, c, reqB); return ok })
}

// An answer can make one session of a harness session and an SDK session. The
// result belongs to the harness session, so nobody else takes it over.
func TestMergedSessionIsNotTakenOver(t *testing.T) {
	alone := Request{HarnessKind: reqA.HarnessKind, HarnessSessionID: reqA.HarnessSessionID}
	t.Run("harness session into the SDK session", func(t *testing.T) {
		r := New()
		a, sdk := mustResolve(t, r, alone), mustResolve(t, r, sdkReq)
		r.AdoptSession(a.TraceSessionID, sdk.TraceSessionID)
		if b := mustResolve(t, r, reqB); b.TraceSessionID == sdk.TraceSessionID {
			t.Error("harness session B has A's ID")
		}
	})
	t.Run("SDK session into the harness session", func(t *testing.T) {
		r := New()
		a, sdk := mustResolve(t, r, alone), mustResolve(t, r, sdkReq)
		r.AdoptSDKSession(sdk.TraceSessionID, a.TraceSessionID)
		if b := mustResolve(t, r, reqB); b.TraceSessionID == a.TraceSessionID {
			t.Error("harness session B has A's ID")
		}
	})
}
