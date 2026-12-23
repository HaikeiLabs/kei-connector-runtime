package sessionid

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
)

// writeSessions writes a session map file with n harness sessions, s-0 to
// s-<n-1>, each with a token and a root run. lastUsed gives their times.
func writeSessions(t *testing.T, dir string, n int, lastUsed func(i int) time.Time) {
	t.Helper()
	m := fileMap{Version: fileVersion}
	for i := range n {
		k := ksKey{byte(i), byte(i >> 8), 1}
		m.Sessions = append(m.Sessions, fileSession{
			TraceSessionID: newV7(), Kind: "claude", HarnessSessionID: fmt.Sprintf("s-%d", i),
			Source: SourceHarness, LastUsed: lastUsed(i),
			KSKeys: []string{fmt.Sprintf("%x", k[:])}, Runs: map[string]uuid.UUID{RootRun: newV7()},
		})
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, FileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readSessions(t *testing.T, dir string) map[string]fileSession {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	var m fileMap
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	got := make(map[string]fileSession, len(m.Sessions))
	for _, s := range m.Sessions {
		got[s.HarnessSessionID] = s
	}
	return got
}

func harnessReq(id string) Request { return Request{HarnessKind: "claude", HarnessSessionID: id} }

// TestLimitDropsTheLongestUnused: s-0 is the oldest entry but is used again,
// so the next oldest make room for the new sessions.
func TestLimitDropsTheLongestUnused(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	start := c.now()
	writeSessions(t, dir, MaxSessions, func(i int) time.Time { return start.Add(time.Duration(i-MaxSessions) * time.Second) })
	before := readSessions(t, dir)
	r := mustOpen(t, dir, c)
	c.set(start.Add(time.Minute))
	mustResolve(t, r, harnessReq("s-0"))
	for i := range 3 {
		mustResolve(t, r, harnessReq(fmt.Sprintf("new-%d", i)))
	}
	mustClose(t, r)

	after := readSessions(t, dir)
	if len(after) != MaxSessions {
		t.Errorf("file holds %d sessions, want %d", len(after), MaxSessions)
	}
	for _, id := range []string{"s-1", "s-2", "s-3"} {
		if _, ok := after[id]; ok {
			t.Errorf("%s, among the longest unused, was kept", id)
		}
	}
	for _, id := range []string{"s-0", "s-4", "new-0", "new-1", "new-2"} {
		if _, ok := after[id]; !ok {
			t.Errorf("%s was dropped while an older one was there", id)
		}
	}
	if after["s-0"].TraceSessionID != before["s-0"].TraceSessionID {
		t.Error("the session in use changed its ID")
	}
	if len(r.sessions) != MaxSessions || len(r.harness) != MaxSessions || len(r.ks) != MaxSessions-3 {
		t.Errorf("memory holds %d sessions, %d harness keys, %d token keys", len(r.sessions), len(r.harness), len(r.ks))
	}
}

// TestLimitIgnoresTimesInTheFuture: the clock was ahead when the file was
// saved. Those entries must not outlive a session that is in use now.
func TestLimitIgnoresTimesInTheFuture(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	ahead := c.now().Add(48 * time.Hour)
	writeSessions(t, dir, MaxSessions, func(int) time.Time { return ahead })
	r := mustOpen(t, dir, c)
	c.set(c.now().Add(time.Second))
	mustResolve(t, r, harnessReq("in-use"))
	mustClose(t, r)
	if _, ok := readSessions(t, dir)["in-use"]; !ok {
		t.Error("the session in use was dropped")
	}
}

// TestLimitWhenTheClockIsSetBack: loaded entries then have times ahead of the
// clock. A write between the two lookups of one record must not drop the
// session that record belongs to.
func TestLimitWhenTheClockIsSetBack(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	start := c.now()
	writeSessions(t, dir, MaxSessions, func(int) time.Time { return start.Add(-time.Minute) })
	r := mustOpen(t, dir, c)
	c.set(start.Add(-2 * time.Hour))
	first := mustResolve(t, r, harnessReq("in-use"))
	for i := range 10 {
		c.set(c.now().Add(time.Second))
		s := mustResolve(t, r, harnessReq("in-use"))
		if s.TraceSessionID != first.TraceSessionID {
			t.Fatalf("record %d: the session in use changed its ID", i)
		}
		mustResolve(t, r, harnessReq(fmt.Sprintf("new-%d", i)))
		c.set(c.now().Add(time.Millisecond))
		if err := r.Save(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RunID(s.TraceSessionID, RootRun); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	for _, s := range readSessions(t, dir) {
		if s.LastUsed.After(c.now()) {
			t.Fatalf("saved a last use of %s, after now (%s)", s.LastUsed, c.now())
		}
	}
}

// TestProcessIDSessionsHaveTheirOwnLimit: they are never saved, so they must
// not push saved conversations out, even when those are older.
func TestProcessIDSessionsHaveTheirOwnLimit(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	for i := range 100 {
		mustResolve(t, r, harnessReq(fmt.Sprintf("s-%d", i)))
	}
	c.set(c.now().Add(time.Hour))
	for i := range MaxSessions {
		mustResolve(t, r, pidReq(i+1))
	}
	mustClose(t, r)
	if got := len(readSessions(t, dir)); got != 100 {
		t.Errorf("file holds %d conversations, want 100", got)
	}
	if got := len(r.sessions) - 100; got != maxPIDSessions {
		t.Errorf("memory holds %d process ID sessions, want %d", got, maxPIDSessions)
	}
	if _, ok := r.harness[harnessKey{kind: "codex", native: fmt.Sprint(MaxSessions)}]; !ok {
		t.Error("the newest process ID session was dropped")
	}
}

// TestProcessIDSessionInUseIsKept: a write between the records of a process ID
// session must not drop it when the map is full of saved conversations.
func TestProcessIDSessionInUseIsKept(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	start := c.now()
	writeSessions(t, dir, MaxSessions, func(int) time.Time { return start })
	r := mustOpen(t, dir, c)
	first := mustResolve(t, r, pidReq(77))
	for i := range 10 {
		c.set(c.now().Add(time.Second))
		s := mustResolve(t, r, pidReq(77))
		if s.TraceSessionID != first.TraceSessionID {
			t.Fatalf("record %d: the session in use changed its ID", i)
		}
		if err := r.Save(); err != nil {
			t.Fatal(err)
		}
		if _, err := r.RunID(s.TraceSessionID, RootRun); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	if got := len(readSessions(t, dir)); got != MaxSessions {
		t.Errorf("file holds %d conversations, want %d", got, MaxSessions)
	}
}

func pidReq(pid int) Request {
	return Request{HarnessKind: "codex", HarnessSessionID: fmt.Sprint(pid), PIDFallback: true}
}

// TestOpenTrimIgnoresFileOrder: sessions are not sorted in the file, so the
// newest may come first. Open must still drop the oldest.
func TestOpenTrimIgnoresFileOrder(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	start := c.now()
	writeSessions(t, dir, MaxSessions+1, func(i int) time.Time { return start.Add(-time.Duration(i) * time.Second) })
	oldest := start.Add(-MaxSessions * time.Second)
	mustClose(t, mustOpen(t, dir, c))
	got := readSessions(t, dir)
	if len(got) != MaxSessions {
		t.Fatalf("file holds %d sessions, want %d", len(got), MaxSessions)
	}
	for id, s := range got {
		if s.LastUsed.Equal(oldest) {
			t.Errorf("kept %s, the session unused the longest", id)
		}
	}
}

// TestOpenTrimsOnce: a file from an older release can hold more and older
// entries. It is trimmed at open, on disk too, and not again at the next one.
func TestOpenTrimsOnce(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	start := c.now()
	writeSessions(t, dir, MaxSessions+30, func(i int) time.Time {
		if i < 10 {
			return start.Add(-8 * day)
		}
		return start.Add(time.Duration(i-MaxSessions-30) * time.Second)
	})
	r, err := Open(dir, 7*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	if got, want := r.Trimmed(), (Trim{Expired: 10, OverLimit: 20, Kept: MaxSessions}); got != want {
		t.Errorf("Trimmed() = %+v, want %+v", got, want)
	}
	// Nothing uses the map, and it is not closed: the file is trimmed anyway.
	deadline := time.Now().Add(10 * time.Second)
	for len(readSessions(t, dir)) != MaxSessions {
		if time.Now().After(deadline) {
			t.Fatalf("file still holds %d sessions", len(readSessions(t, dir)))
		}
		time.Sleep(5 * time.Millisecond)
	}
	mustClose(t, r)
	after := readSessions(t, dir)
	if _, ok := after["s-29"]; ok {
		t.Error("s-29 was kept over a newer one")
	}
	if _, ok := after["s-30"]; !ok {
		t.Error("s-30 was dropped")
	}
	again, err := Open(dir, 7*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = again.Close() })
	if got, want := again.Trimmed(), (Trim{Kept: MaxSessions}); got != want {
		t.Errorf("second open: Trimmed() = %+v, want %+v", got, want)
	}
}

// TestLimitUnderLoad: at the limit, a session just resolved is still there
// for its run ID while the writer trims the map.
func TestLimitUnderLoad(t *testing.T) {
	dir := t.TempDir()
	start := time.Now()
	writeSessions(t, dir, MaxSessions, func(i int) time.Time { return start.Add(-time.Hour) })
	r, err := Open(dir, 7*day, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 50 {
				s, err := r.Resolve(harnessReq(fmt.Sprintf("g%d-%d", g, i)))
				if err == nil {
					_, err = r.RunID(s.TraceSessionID, RootRun)
				}
				if err != nil {
					t.Errorf("g%d-%d: %v", g, i, err)
				}
			}
		}()
	}
	wg.Wait()
	mustClose(t, r)
	after := readSessions(t, dir)
	if len(after) != MaxSessions {
		t.Errorf("file holds %d sessions, want %d", len(after), MaxSessions)
	}
	for g := range 8 {
		for i := range 50 {
			if _, ok := after[fmt.Sprintf("g%d-%d", g, i)]; !ok {
				t.Errorf("g%d-%d was dropped while older ones were there", g, i)
			}
		}
	}
}

// TestResumeAfterExpiry: a session resumed after its entry expired gets a new
// ID, and takes the old one back when the control plane answers with it.
func TestResumeAfterExpiry(t *testing.T) {
	c := newClock()
	r, err := Open(t.TempDir(), 7*day, c.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	old := mustResolve(t, r, harnessReq("s")).TraceSessionID
	c.set(c.now().Add(7 * day))
	if got := mustResolve(t, r, harnessReq("s")).TraceSessionID; got != old {
		t.Fatalf("resumed after 7 days: ID %s, want %s", got, old)
	}
	c.set(c.now().Add(7*day + time.Second))
	fresh := mustResolve(t, r, harnessReq("s")).TraceSessionID
	if fresh == old {
		t.Fatal("the entry did not expire")
	}
	r.AdoptSession(fresh, old)
	if got := mustResolve(t, r, harnessReq("s")).TraceSessionID; got != old {
		t.Errorf("after the answer: ID %s, want %s", got, old)
	}
}
