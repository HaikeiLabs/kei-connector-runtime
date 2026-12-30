package pdp

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// TestSessionsCreateGetEnd: named sessions get distinct opaque ids, read
// back their own subject, and end independently of each other and of the
// default session. The end hook runs once per session.
func TestSessionsCreateGetEnd(t *testing.T) {
	s := NewSessions()
	var ended []string
	var mu sync.Mutex
	s.OnEnd(func(id string) { mu.Lock(); ended = append(ended, id); mu.Unlock() })

	a, err := s.Create(Subject{UserID: "u-alice", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Create(Subject{UserID: "u-bob", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	if a == b || !strings.HasPrefix(a, "ks_") || len(a) != 3+43 {
		t.Fatalf("ids %q %q: want distinct ks_ + 43 base64url characters", a, b)
	}
	for id, want := range map[string]string{a: "u-alice", b: "u-bob"} {
		if sub, ok := s.Get(id); !ok || sub.UserID != want {
			t.Errorf("Get(%q) = %+v %v, want %s", id, sub, ok, want)
		}
	}
	if _, err := s.Create(Subject{Status: StatusLinked}); err == nil {
		t.Error("a linked named session started without a user id")
	}

	if !s.EndID(a) || s.EndID(a) {
		t.Fatal("EndID must report true once, then false")
	}
	if _, ok := s.Get(a); ok {
		t.Error("an ended session is still readable")
	}
	if sub, ok := s.Get(b); !ok || sub.UserID != "u-bob" {
		t.Error("ending one session ended another")
	}
	if _, ok := s.Get("ks_never-created"); ok {
		t.Error("an unknown id is readable")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ended) != 1 || ended[0] != a {
		t.Errorf("end hook ran for %v, want exactly [%s]", ended, a)
	}
}

func TestSessionGroupsAreCopiedAtCreateAndGet(t *testing.T) {
	s := NewSessions()
	groups := []string{"original"}
	id, err := s.Create(Subject{UserID: "u-groups", Status: StatusLinked, Groups: groups})
	if err != nil {
		t.Fatal(err)
	}
	groups[0] = "caller-mutated"
	first, ok := s.Get(id)
	if !ok || first.Groups[0] != "original" {
		t.Fatalf("caller mutation changed stored groups: %+v, live=%t", first, ok)
	}
	first.Groups[0] = "returned-mutated"
	second, ok := s.Get(id)
	if !ok || second.Groups[0] != "original" {
		t.Fatalf("returned mutation changed stored groups: %+v, live=%t", second, ok)
	}
}

func TestSelectSnapshotMinimizesActiveSubjectBeforeEnd(t *testing.T) {
	s := NewSessions()
	id, err := s.Create(Subject{
		AgentID: "agent-snapshot", SubjectKind: "user", UserID: "u-snapshot",
		Email: "snapshot@example.test", Source: "discord", ExternalID: "external-snapshot",
		Status: StatusUnlinked, Token: "private-token",
		Groups: []string{"original"}, Enrollment: []byte(`{"code":"original"}`),
	})
	if err != nil {
		t.Fatal(err)
	}

	snapshot, ok := s.selectSnapshot(id)
	if !ok || snapshot.AgentID != "agent-snapshot" || snapshot.SubjectKind != "user" || snapshot.UserID != "u-snapshot" ||
		snapshot.Email != "snapshot@example.test" || snapshot.Source != "discord" || snapshot.ExternalID != "external-snapshot" ||
		snapshot.Status != StatusUnlinked || len(snapshot.Groups) != 1 || snapshot.Groups[0] != "original" {
		t.Fatalf("selectSnapshot omitted included fields: %+v, %t", snapshot, ok)
	}
	if snapshot.Token != "" || snapshot.Enrollment != nil {
		t.Fatalf("selector returned private fields: token=%q enrollment=%q", snapshot.Token, snapshot.Enrollment)
	}
	snapshot.Groups[0] = "mutated"
	second, ok := s.selectSnapshot(id)
	if !ok || second.Status != StatusUnlinked || second.Token != "" || second.Enrollment != nil || second.Groups[0] != "original" {
		t.Fatalf("snapshot mutation changed stored subject or fields leaked: %+v, live=%t", second, ok)
	}
	stored, ok := s.Get(id)
	if !ok || stored.Token != "private-token" || string(stored.Enrollment) != `{"code":"original"}` || stored.Groups[0] != "original" {
		t.Fatalf("selector changed stored subject: %+v, live=%t", stored, ok)
	}
	if !s.EndID(id) {
		t.Fatal("EndID did not end selected entry")
	}
	if _, ok := s.selectSnapshot(id); ok {
		t.Fatal("selected an entry after EndID")
	}
}

func TestSelectSnapshotRejectsRevokedAndRunsEndHookOutsideLocks(t *testing.T) {
	s := NewSessions()
	id, err := s.Create(Subject{UserID: "u-revoked", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	s.revokeIf(func(Subject) bool { return true })
	if _, ok := s.selectSnapshot(id); ok {
		t.Fatal("selected a revoked session")
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	s.OnEnd(func(got string) {
		if got != id {
			t.Errorf("end hook id %q, want %q", got, id)
		}
		close(entered)
		<-release
	})
	done := make(chan bool, 1)
	go func() { done <- s.EndID(id) }()
	<-entered
	if _, ok := s.selectSnapshot(id); ok {
		t.Fatal("selected while the end hook was blocked")
	}
	close(release)
	if !<-done {
		t.Fatal("EndID did not end revoked entry")
	}
}

func TestSelectSnapshotExpiryPreservesRecycleMarker(t *testing.T) {
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })
	id, err := s.Create(Subject{UserID: "u-expired", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(SessionMaxAge)
	if _, ok := s.selectSnapshot(id); ok {
		t.Fatal("selected a max-age-expired session")
	}
	if !s.ConsumeRecycled(id) || s.ConsumeRecycled(id) {
		t.Fatal("max-age recycle marker was not one-shot")
	}
}

// pauseNextSelection uses the supported clock injection point, which
// selectSnapshot calls after acquiring both lifecycle and entry locks.
func pauseNextSelection(t *testing.T, s *Sessions) (<-chan struct{}, func()) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	clock := s.now
	var once sync.Once
	releaseSelection := func() { once.Do(func() { close(release) }) }
	t.Cleanup(releaseSelection)
	var selectionOnce sync.Once
	s.SetNow(func() time.Time {
		selectionOnce.Do(func() {
			close(entered)
			<-release
		})
		return clock()
	})
	return entered, releaseSelection
}

func waitForSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestSelectSnapshotLifecycleInterleavings(t *testing.T) {
	// In selector-first cases, the barrier proves selectSnapshot owns both
	// locks; competitor goroutine start is not independently proven. Reverse
	// order cases below are deliberately sequential, not concurrent races.
	t.Run("selection precedes EndID", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "selected-generation", Status: StatusLinked})
		entered, release := pauseNextSelection(t, s)
		type result struct {
			sub Subject
			ok  bool
		}
		selected := make(chan result, 1)
		go func() { sub, ok := s.selectSnapshot(id); selected <- result{sub, ok} }()
		waitForSignal(t, entered, "selector barrier")
		ended := make(chan bool, 1)
		go func() { ended <- s.EndID(id) }()
		release()
		got := <-selected
		if !got.ok || got.sub.UserID != "selected-generation" || !<-ended {
			t.Fatalf("selection-first results = %+v, end=%v", got, s.Exists(id))
		}
	})

	t.Run("EndID precedes selection", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "ended-generation", Status: StatusLinked})
		if !s.EndID(id) {
			t.Fatal("EndID failed")
		}
		if _, ok := s.selectSnapshot(id); ok {
			t.Fatal("selected after EndID")
		}
	})

	t.Run("selection precedes replacement", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "old-generation", Status: StatusLinked})
		oldValue, _ := s.byID.Load(id)
		old := oldValue.(*idSession)
		entered, release := pauseNextSelection(t, s)
		type result struct {
			sub Subject
			ok  bool
		}
		selected := make(chan result, 1)
		go func() { sub, ok := s.selectSnapshot(id); selected <- result{sub, ok} }()
		waitForSignal(t, entered, "selector barrier")
		replacementNow := time.Now().UnixNano()
		replacement := &idSession{sub: Subject{UserID: "new-generation", Status: StatusLinked}, startedAt: replacementNow}
		replacement.lastUsed.Store(replacementNow)
		replaced := make(chan struct{})
		go func() { s.insert(id, replacement); close(replaced) }()
		release()
		got := <-selected
		<-replaced
		current, exists := s.byID.Load(id)
		if !got.ok || got.sub.UserID != "old-generation" || !exists || current != replacement || current == old {
			t.Fatalf("selection/replacement generations = %+v, current=%+v", got, current)
		}
	})

	t.Run("replacement precedes selection", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "old-generation", Status: StatusLinked})
		replacement := &idSession{sub: Subject{UserID: "new-generation", Status: StatusLinked}, startedAt: s.now().UnixNano()}
		replacement.lastUsed.Store(s.now().UnixNano())
		s.insert(id, replacement)
		got, ok := s.selectSnapshot(id)
		if !ok || got.UserID != "new-generation" {
			t.Fatalf("selected %+v, %t", got, ok)
		}
	})

	t.Run("selection precedes revoke", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "u-race", Status: StatusLinked})
		entered, release := pauseNextSelection(t, s)
		type result struct {
			sub Subject
			ok  bool
		}
		selected := make(chan result, 1)
		go func() { sub, ok := s.selectSnapshot(id); selected <- result{sub, ok} }()
		waitForSignal(t, entered, "selector barrier")
		revoked := make(chan struct{})
		go func() { s.revokeIf(func(Subject) bool { return true }); close(revoked) }()
		release()
		got := <-selected
		<-revoked
		if !got.ok || got.sub.Status != StatusLinked {
			t.Fatalf("selection-first result = %+v", got)
		}
		if got, ok := s.selectSnapshot(id); ok || got.Status != "" {
			t.Fatalf("post-revoke selection = %+v, %t", got, ok)
		}
	})

	t.Run("revoke precedes selection", func(t *testing.T) {
		s := NewSessions()
		id, _ := s.Create(Subject{UserID: "u-race", Status: StatusLinked})
		s.revokeIf(func(Subject) bool { return true })
		if _, ok := s.selectSnapshot(id); ok {
			t.Fatal("selected after revoke")
		}
	})
}

func TestSelectSnapshotExpiryMarkerAndHooksAreDeterministic(t *testing.T) {
	t.Run("expiry while selector owns locks publishes exact marker", func(t *testing.T) {
		s := NewSessions()
		var now atomic.Int64
		now.Store(time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC).UnixNano())
		s.SetNow(func() time.Time { return time.Unix(0, now.Load()) })
		id, _ := s.Create(Subject{UserID: "expired-generation", Status: StatusLinked})
		entryValue, _ := s.byID.Load(id)
		entry := entryValue.(*idSession)
		entered, release := pauseNextSelection(t, s)
		endedHook, recycledHook := make(chan struct{}), make(chan struct{})
		s.OnEnd(func(got string) {
			if got != id {
				t.Errorf("onEnd id=%q", got)
			}
			close(endedHook)
		})
		s.OnRecycle(func(got string) {
			if got != id {
				t.Errorf("onRecycle id=%q", got)
			}
			close(recycledHook)
		})
		result := make(chan bool, 1)
		go func() { _, ok := s.selectSnapshot(id); result <- ok }()
		waitForSignal(t, entered, "selector barrier")
		now.Add(int64(SessionMaxAge))
		recycleResult := make(chan bool, 1)
		go func() { recycleResult <- s.recycle(id, entry) }()
		release()
		if <-result {
			t.Fatal("selected max-age-expired generation")
		}
		if <-recycleResult {
			t.Fatal("losing recycle removed an already recycled generation")
		}
		waitForSignal(t, endedHook, "end hook")
		waitForSignal(t, recycledHook, "recycle hook")
		if !s.ConsumeRecycled(id) || s.ConsumeRecycled(id) {
			t.Fatal("expected one exact recycle marker")
		}
	})

	t.Run("replacement clears old marker and selected replacement is exact", func(t *testing.T) {
		s := NewSessions()
		now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
		s.SetNow(func() time.Time { return now })
		id, _ := s.Create(Subject{UserID: "expired-generation", Status: StatusLinked})
		now = now.Add(SessionMaxAge)
		if _, ok := s.selectSnapshot(id); ok {
			t.Fatal("selected expired generation")
		}
		replacement := &idSession{sub: Subject{UserID: "replacement-generation", Status: StatusLinked}, startedAt: now.UnixNano()}
		replacement.lastUsed.Store(now.UnixNano())
		s.insert(id, replacement)
		got, ok := s.selectSnapshot(id)
		if !ok || got.UserID != "replacement-generation" || s.ConsumeRecycled(id) {
			t.Fatalf("replacement selection=%+v, %t; stale marker survived", got, ok)
		}
	})

	t.Run("selector expiry hooks reenter after locks and marker publication", func(t *testing.T) {
		s := NewSessions()
		now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
		s.SetNow(func() time.Time { return now })
		id, _ := s.Create(Subject{UserID: "expired-generation", Status: StatusLinked})
		now = now.Add(SessionMaxAge)
		onEnd, onRecycle := make(chan struct{}), make(chan struct{})
		s.OnEnd(func(got string) {
			if got != id || !s.ConsumeRecycled(id) {
				t.Errorf("onEnd did not observe published marker for %q", got)
			}
			close(onEnd)
		})
		s.OnRecycle(func(got string) {
			if got != id {
				t.Errorf("onRecycle id=%q", got)
			}
			if _, ok := s.selectSnapshot(id); ok {
				t.Error("reentrant hook selected removed entry")
			}
			close(onRecycle)
		})
		if _, ok := s.selectSnapshot(id); ok {
			t.Fatal("selected expired generation")
		}
		<-onEnd
		<-onRecycle
		if s.ConsumeRecycled(id) {
			t.Fatal("hook did not consume the one-shot marker")
		}
	})
}

func TestSessionsDoNotStoreEmptyDefaultSession(t *testing.T) {
	s := NewSessions()
	if err := s.Start(Subject{UserID: "u-default", Status: StatusLinked}); err == nil {
		t.Fatal("Start accepted an empty/default session")
	}
	if _, ok := s.Get(DefaultSession); ok || s.Exists(DefaultSession) {
		t.Fatal("the empty session is still stored or live")
	}
	if s.EndID(DefaultSession) {
		t.Fatal("EndID reported an empty session as live")
	}
}

// TestSessionsIdleTTL: a named session ends after the idle TTL without use;
// each use restarts the clock and Sweep ends idle ones.
func TestSessionsIdleTTL(t *testing.T) {
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return now }
	s.SetIdleTTL(time.Minute)
	var ended atomic.Int32
	s.OnEnd(func(string) { ended.Add(1) })

	used, _ := s.Create(Subject{UserID: "u-1", Status: StatusLinked})
	idle, _ := s.Create(Subject{UserID: "u-2", Status: StatusLinked})

	now = now.Add(50 * time.Second)
	if _, ok := s.Get(used); !ok {
		t.Fatal("session expired early")
	}
	now = now.Add(50 * time.Second) // used: 50s idle; idle: 100s idle
	if got := s.Sweep(); len(got) != 1 || got[0] != idle {
		t.Fatalf("Sweep = %v, want [%s]", got, idle)
	}
	if !s.Exists(used) || s.Exists(idle) {
		t.Fatal("sweep ended the wrong session")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := s.Get(used); ok {
		t.Fatal("an idle session was still readable after the TTL")
	}
	if ended.Load() != 2 {
		t.Errorf("end hook ran %d times, want 2", ended.Load())
	}
}

// TestSessionsConcurrent: many goroutines create, read and end their own
// sessions at once; each only ever sees its own subject (run with -race).
func TestSessionsConcurrent(t *testing.T) {
	s := NewSessions()
	var wg sync.WaitGroup
	for g := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			user := fmt.Sprintf("u-%d", g)
			id, err := s.Create(Subject{UserID: user, Status: StatusLinked})
			if err != nil {
				t.Error(err)
				return
			}
			for range 200 {
				if sub, ok := s.Get(id); !ok || sub.UserID != user {
					t.Errorf("session %s read %+v %v", user, sub, ok)
					return
				}
			}
			if !s.EndID(id) {
				t.Errorf("session %s did not end", user)
			}
		}()
	}
	wg.Wait()
	if n := s.Len(); n != 0 {
		t.Errorf("%d sessions left", n)
	}
}

func TestEvaluatePerSession(t *testing.T) {
	useV2Fixtures(t)
	sessions := NewSessions()
	e, _, _ := newTestEvaluator(t, testNow, v2SnapshotBundle(t, testNow, 42, v2Identities()), sessions)
	linked, _ := sessions.Create(Subject{UserID: "u-alice", Status: StatusLinked})

	reason := func(id string) ReasonCode {
		t.Helper()
		d, err := e.Evaluate(context.Background(), Request{Session: id, Tool: "github.create_issue"})
		if err != nil {
			t.Fatal(err)
		}
		return d.ReasonCode
	}
	if got := reason(linked); got != "preflight_required" {
		t.Errorf("linked session: reason %q, want preflight_required", got)
	}
	if got := reason(""); got != ReasonSessionNotFound {
		t.Errorf("empty session: reason %q, want %s", got, ReasonSessionNotFound)
	}
	if got := reason("ks_unknown"); got != ReasonSessionNotFound {
		t.Errorf("unknown id: reason %q, want %s", got, ReasonSessionNotFound)
	}
	d, _ := e.Evaluate(context.Background(), Request{Session: "ks_unknown", Tool: "github.create_issue"})
	if d.Allow || d.DenySource != "identity" {
		t.Errorf("unknown id decision = %+v", d)
	}
	g, _ := e.EvaluateConnector(context.Background(), Request{Session: "ks_unknown", Connector: &ConnectorTarget{ConnectorID: "c", Capability: "x"}})
	if g.Allow || g.HasSession || g.ReasonCode != ReasonSessionNotFound {
		t.Errorf("unknown id connector grant = %+v", g)
	}
	sessions.EndID(linked)
	if got := reason(linked); got != ReasonSessionNotFound {
		t.Errorf("ended session: reason %q, want %s", got, ReasonSessionNotFound)
	}
}

func TestReconcileSessionsPerSession(t *testing.T) {
	useV2Fixtures(t)
	sessions := NewSessions()
	e, _, _ := newTestEvaluator(t, testNow, v2SnapshotBundle(t, testNow, 42, v2Identities()), sessions)
	alice, _ := sessions.Create(Subject{UserID: "u-alice", Source: "discord", ExternalID: "ext-alice", Status: StatusLinked})
	bob, _ := sessions.Create(Subject{UserID: "u-bob", Source: "discord", ExternalID: "ext-bob", Status: StatusLinked})

	e.memberships = func(*policybundle.Verified, time.Time) policybundle.Memberships {
		return fakeMemberships{"u-alice": {granted: false}, "u-bob": {granted: true}}
	}
	revoked := e.ReconcileSessions()
	e.memberships = policybundle.BundleMembershipsAt
	if len(revoked) != 1 || revoked[0] != alice {
		t.Fatalf("revoked %v, want only alice's session %s", revoked, alice)
	}
	for id, want := range map[string]Status{alice: StatusRevoked, bob: StatusLinked} {
		if sub, _ := sessions.Get(id); sub.Status != want {
			t.Errorf("session %q status %s, want %s", id, sub.Status, want)
		}
	}

	e.RevokeSession()
	if sub, _ := sessions.Get(bob); sub.Status != StatusRevoked {
		t.Errorf("after installation revocation session %q is %s", bob, sub.Status)
	}
}

func TestEmptySessionIsNotLive(t *testing.T) {
	sessions := NewSessions()
	e := &Evaluator{sessions: sessions}
	if _, ok, reason := e.sessionSnapshot(""); ok || reason != ReasonSessionNotFound {
		t.Fatalf("sessionSnapshot(empty) = %t, %q; want false, %q", ok, reason, ReasonSessionNotFound)
	}
	if d, err := e.Evaluate(context.Background(), Request{Tool: "github.create_issue"}); err != nil || d.ReasonCode != ReasonSessionNotFound {
		t.Errorf("Evaluate(empty) = %+v, %v; want %s", d, err, ReasonSessionNotFound)
	}
	if g, err := e.EvaluateConnector(context.Background(), Request{Connector: &ConnectorTarget{ConnectorID: "c", Capability: "x"}}); err != nil || g.ReasonCode != ReasonSessionNotFound {
		t.Errorf("EvaluateConnector(empty) = %+v, %v; want %s", g, err, ReasonSessionNotFound)
	}
	if d, err := e.AuthorizeShell(context.Background(), "", "git status", "agent"); err != nil || d.ReasonCode != ReasonSessionNotFound {
		t.Errorf("AuthorizeShell(empty) = %+v, %v; want %s", d, err, ReasonSessionNotFound)
	}
	if d, err := e.AuthorizeV2Model(context.Background(), "", "agent", "profile"); err != nil || d.ReasonCode != ReasonSessionNotFound {
		t.Errorf("AuthorizeV2Model(empty) = %+v, %v; want %s", d, err, ReasonSessionNotFound)
	}
}

func TestRevokingServicePrincipalSessionPreservesTypedSubject(t *testing.T) {
	sessions := NewSessions()
	id, err := sessions.Create(Subject{SubjectKind: "service_principal", UserID: "sp-intake", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	sessions.revokeIf(func(Subject) bool { return true })
	sub, ok := sessions.Get(id)
	if !ok || sub.Status != StatusRevoked || sub.SubjectKind != "service_principal" {
		t.Fatalf("revoked principal subject = %+v, live=%t", sub, ok)
	}
}

// TestSessionsMaxAge: a named session is recycled after 8 hours (max age)
// regardless of use; the next policy decision returns
// session_revalidation_required; onRecycle and onEnd both fire.
func TestSessionsMaxAge(t *testing.T) {
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })
	s.SetIdleTTL(time.Minute)

	var ended atomic.Int32    // onEnd fires for any session end
	var recycled atomic.Int32 // onRecycle fires only for max-age recycle
	s.OnEnd(func(string) { ended.Add(1) })
	s.OnRecycle(func(string) { recycled.Add(1) })

	young, _ := s.Create(Subject{UserID: "u-young", Status: StatusLinked})
	old, _ := s.Create(Subject{UserID: "u-old", Status: StatusLinked})

	// Both are still live before 8 h.
	if _, ok := s.Get(young); !ok {
		t.Fatal("young session expired before max age")
	}
	if _, ok := s.Get(old); !ok {
		t.Fatal("old session expired before max age")
	}

	// Advance 8 h + 1 s so both exceed max age.
	now = now.Add(SessionMaxAge + time.Second)

	// Accessing old recycles it: onEnd + onRecycle fire, recycled recorded.
	if _, ok := s.Get(old); ok {
		t.Fatal("old session should have been recycled")
	}
	if ended.Load() != 1 {
		t.Errorf("onEnd ran %d times, want 1", ended.Load())
	}
	if recycled.Load() != 1 {
		t.Errorf("onRecycle ran %d times, want 1", recycled.Load())
	}

	// ConsumeRecycled reports true exactly once.
	if !s.ConsumeRecycled(old) {
		t.Error("ConsumeRecycled(old) should be true")
	}
	if s.ConsumeRecycled(old) {
		t.Error("ConsumeRecycled(old) should be false after consumption")
	}
	if s.Exists(old) {
		t.Error("old session should not exist after recycle")
	}

	// Young is still live (not yet accessed after max age).
	if _, ok := s.Get(young); ok {
		t.Fatal("young session should also have been recycled on access")
	}
	if ended.Load() != 2 {
		t.Errorf("onEnd ran %d times, want 2", ended.Load())
	}
	if recycled.Load() != 2 {
		t.Errorf("onRecycle ran %d times, want 2", recycled.Load())
	}

}

// BenchmarkSessionWithReasonParallel compares hot-key and distributed-key
// normal misses. The hot key intentionally retains per-ID serialization.
func BenchmarkSessionWithReasonParallel(b *testing.B) {
	for _, tc := range []struct {
		name string
		ids  int
	}{
		{name: "same_id", ids: 1},
		{name: "many_ids", ids: 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := NewSessions()
			ids := make([]string, tc.ids)
			for i := range ids {
				ids[i] = fmt.Sprintf("missing-%d", i)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					s.sessionWithReason(ids[i%len(ids)])
					i++
				}
			})
		})
	}
}

// BenchmarkSessionWithReasonLive compares hit performance for one hot session
// and a distributed set of live sessions.
func BenchmarkSessionWithReasonLive(b *testing.B) {
	for _, tc := range []struct {
		name string
		ids  int
	}{
		{name: "same_id", ids: 1},
		{name: "many_ids", ids: 1024},
	} {
		b.Run(tc.name, func(b *testing.B) {
			s := NewSessions()
			ids := make([]string, tc.ids)
			for i := range ids {
				ids[i] = fmt.Sprintf("live-%d", i)
				e := &idSession{sub: Subject{UserID: "u", Status: StatusLinked}, pinned: true}
				s.insert(ids[i], e)
			}
			b.ReportAllocs()
			b.RunParallel(func(pb *testing.PB) {
				i := 0
				for pb.Next() {
					s.sessionWithReason(ids[i%len(ids)])
					i++
				}
			})
		})
	}
}

func TestRecycleShardMutexesShareOnlyOnCollisions(t *testing.T) {
	const heldID = "shard-lock-held"
	otherShard := "other-shard"
	for recycleShard(otherShard) == recycleShard(heldID) {
		otherShard += "x"
	}
	collision := "collision"
	for recycleShard(collision) != recycleShard(heldID) {
		collision += "x"
	}

	s := NewSessions()
	heldMu := &s.recycleMu[recycleShard(heldID)]
	otherMu := &s.recycleMu[recycleShard(otherShard)]
	collisionMu := &s.recycleMu[recycleShard(collision)]
	if heldMu == otherMu {
		t.Fatal("different shards unexpectedly share a mutex")
	}
	if heldMu != collisionMu {
		t.Fatal("colliding IDs do not share a mutex")
	}

	heldMu.Lock()
	locked := true
	defer func() {
		if locked {
			heldMu.Unlock()
		}
	}()
	if !otherMu.TryLock() {
		t.Fatal("different-shard mutex was unavailable while held shard was locked")
	}
	otherMu.Unlock()
	if collisionMu.TryLock() {
		collisionMu.Unlock()
		t.Fatal("same-shard mutex was available while locked")
	}
	heldMu.Unlock()
	locked = false
	if !collisionMu.TryLock() {
		t.Fatal("same-shard mutex remained unavailable after unlock")
	}
	collisionMu.Unlock()
}

func TestRecycleHooksCanReenterSessionLifecycle(t *testing.T) {
	s := NewSessions()
	now := time.Now()
	s.SetNow(func() time.Time { return now })
	id := "hook-reentry"
	e := &idSession{sub: Subject{UserID: "u", Status: StatusLinked}, startedAt: now.Add(-SessionMaxAge).UnixNano()}
	s.byID.Store(id, e)
	called := make(chan struct{}, 2)
	s.OnEnd(func(got string) {
		if got != id {
			t.Errorf("hook id %q, want %q", got, id)
		}
		s.ConsumeRecycled(id)
		called <- struct{}{}
	})
	s.OnRecycle(func(got string) {
		if got != id {
			t.Errorf("recycle hook id %q, want %q", got, id)
		}
		s.insert(id, &idSession{sub: Subject{UserID: "new", Status: StatusLinked}, pinned: true})
		called <- struct{}{}
	})
	done := make(chan bool, 1)
	go func() { done <- s.recycle(id, e) }()
	select {
	case recycled := <-done:
		if !recycled {
			t.Fatal("expected session recycle")
		}
	case <-time.After(time.Second):
		t.Fatal("recycle hook deadlocked while reentering lifecycle")
	}
	for range 2 {
		<-called
	}
	if got, ok := s.Get(id); !ok || got.UserID != "new" {
		t.Fatalf("hook replacement = %+v, live=%t", got, ok)
	}
	if s.ConsumeRecycled(id) {
		t.Fatal("hook consumed marker left stale")
	}
}

func TestRecycleMarkerAndExactRemovalAreAtomic(t *testing.T) {
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })
	id := "ks_reused"
	old := &idSession{sub: Subject{UserID: "u-old", Status: StatusLinked}, startedAt: now.Add(-SessionMaxAge).UnixNano()}
	s.byID.Store(id, old)

	var ended, recycled atomic.Int32
	s.OnEnd(func(got string) {
		if got != id {
			t.Errorf("onEnd id %q, want %q", got, id)
		}
		ended.Add(1)
	})
	s.OnRecycle(func(string) {
		recycled.Add(1)
	})

	// The old entry is replaced before its delayed recycle attempt. A stale
	// recycler must neither remove the replacement nor publish a marker for it.
	replacement := &idSession{sub: Subject{UserID: "u-new", Status: StatusLinked}, startedAt: now.UnixNano()}
	replacement.lastUsed.Store(now.UnixNano())
	s.insert(id, replacement)
	if s.recycle(id, old) {
		t.Fatal("stale recycler removed a replacement entry")
	}
	if got, ok := s.Get(id); !ok || got.UserID != "u-new" {
		t.Fatalf("replacement session = %+v, %t", got, ok)
	}
	if s.ConsumeRecycled(id) {
		t.Fatal("stale recycler published a marker for the replacement")
	}
	if ended.Load() != 0 || recycled.Load() != 0 {
		t.Fatalf("stale recycler hooks: onEnd=%d onRecycle=%d", ended.Load(), recycled.Load())
	}

	// Age the replacement and race multiple callers. The exact entry can be
	// removed once, and its per-ID marker can be consumed by only one caller.
	old = replacement
	old.startedAt = now.Add(-SessionMaxAge).UnixNano()
	const callers = 32
	var wg sync.WaitGroup
	var gotMarker atomic.Int32
	start := make(chan struct{})
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if s.recycle(id, old) {
				return
			}
			if s.ConsumeRecycled(id) {
				gotMarker.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if ended.Load() != 1 || recycled.Load() != 1 {
		t.Fatalf("recycle hooks: onEnd=%d onRecycle=%d, want once", ended.Load(), recycled.Load())
	}
	if gotMarker.Load() != 1 || s.ConsumeRecycled(id) {
		t.Fatal("recycled marker should be consumed once by a caller, not by a callback")
	}
}

func TestRecycledMarkerClearedBeforeSameIDInsertion(t *testing.T) {
	s := NewSessions()
	id := "ks_reused"
	s.recycled.Store(id, struct{}{})
	replacement := &idSession{sub: Subject{UserID: "u-new", Status: StatusLinked}}
	s.insert(id, replacement)
	if s.ConsumeRecycled(id) {
		t.Fatal("prior generation marker leaked into replacement")
	}
}

func TestConsumeRecycledUsesCurrentIDMarkerAfterClearAndRepublish(t *testing.T) {
	s := NewSessions()
	id := "marker-aba-id-level"

	// Model marker A being observed, then cleared by insertion and marker B
	// being published before the consumer's write-locked deletion. Consume is
	// intentionally ID-level: it consumes whichever marker is current, not a
	// generation-specific marker snapshot.
	mu := &s.recycleMu[recycleShard(id)]
	mu.Lock()
	s.recycled.Store(id, struct{}{}) // A
	_, _ = s.recycled.LoadAndDelete(id)
	s.recycled.Store(id, struct{}{}) // B
	mu.Unlock()

	if !s.ConsumeRecycled(id) {
		t.Fatal("current marker B should be consumed for the ID")
	}
	if s.ConsumeRecycled(id) {
		t.Fatal("marker should be consumed exactly once")
	}
}

func TestConcurrentConsumersTakeOneRecycleMarker(t *testing.T) {
	s := NewSessions()
	id := "one-shot-marker"
	s.recycled.Store(id, struct{}{})

	const consumers = 32
	start := make(chan struct{})
	var got atomic.Int32
	var wg sync.WaitGroup
	for range consumers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if s.ConsumeRecycled(id) {
				got.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got.Load() != 1 {
		t.Fatalf("successful consumers = %d, want exactly one", got.Load())
	}
}

func TestSessionWithReasonConsumesRecyclePublishedAfterFirstMiss(t *testing.T) {
	s := NewSessions()
	id := "recycle-after-marker-miss"
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	e := &idSession{sub: Subject{UserID: "u", Status: StatusLinked}, startedAt: now.Add(-SessionMaxAge).UnixNano()}
	e.lastUsed.Store(now.UnixNano())
	s.byID.Store(id, e)

	// The first ConsumeRecycled misses. live() then calls now; recycle there
	// deterministically removes the entry and publishes a marker before live
	// returns its miss, so sessionWithReason's second consume must find it.
	s.SetNow(func() time.Time {
		s.recycle(id, e)
		return now
	})
	got, reason := s.sessionWithReason(id)
	if got != nil || reason != ReasonSessionRevalidationRequired {
		t.Fatalf("sessionWithReason = (%v, %q), want nil/revalidation_required", got, reason)
	}
	if s.ConsumeRecycled(id) {
		t.Fatal("second consume should have taken the newly published marker")
	}
}

func TestStressConcurrentReplacementRecycleAndMarkerConsume(t *testing.T) {
	const id = "ks_reused_concurrently"
	for range 100 {
		s := NewSessions()
		now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
		s.SetNow(func() time.Time { return now })
		old := &idSession{sub: Subject{UserID: "u-old", Status: StatusLinked}, startedAt: now.Add(-SessionMaxAge).UnixNano()}
		s.byID.Store(id, old)

		var ended, recycled atomic.Int32
		s.OnEnd(func(got string) {
			if got != id {
				t.Errorf("onEnd id %q, want %q", got, id)
			}
			ended.Add(1)
		})
		s.OnRecycle(func(got string) {
			if got != id {
				t.Errorf("onRecycle id %q, want %q", got, id)
			}
			recycled.Add(1)
		})

		replacement := &idSession{sub: Subject{UserID: "u-new", Status: StatusLinked}, startedAt: now.UnixNano()}
		replacement.lastUsed.Store(now.UnixNano())
		// Hold the lifecycle lock until every goroutine is ready. The barrier
		// creates contention, but intentionally does not claim to force a
		// particular lock-acquisition order or the read-lock upgrade window.
		lifecycle := &s.recycleMu[recycleShard(id)]
		lifecycle.Lock()
		ready := make(chan struct{}, 3)
		start := make(chan struct{})
		consumed := make(chan bool, 1)
		recycleWon := make(chan bool, 1)
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			s.insert(id, replacement)
		}()
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			recycleWon <- s.recycle(id, old)
		}()
		go func() {
			defer wg.Done()
			ready <- struct{}{}
			<-start
			consumed <- s.ConsumeRecycled(id)
		}()
		for range 3 {
			<-ready
		}
		close(start)
		lifecycle.Unlock()

		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("same-ID replacement/recycle/consume deadlocked")
		}
		<-consumed
		won := <-recycleWon

		if got, ok := s.Get(id); !ok || got.UserID != "u-new" {
			t.Fatalf("replacement session = %+v, live=%t", got, ok)
		}
		if s.ConsumeRecycled(id) {
			t.Fatal("prior-generation recycle marker was attributed to replacement")
		}
		wantCallbacks := int32(0)
		if won {
			wantCallbacks = 1
		}
		if endCount, recycleCount := ended.Load(), recycled.Load(); endCount != wantCallbacks || recycleCount != wantCallbacks {
			t.Fatalf("recycle won=%t: callbacks onEnd=%d onRecycle=%d, want %d each", won, endCount, recycleCount, wantCallbacks)
		}
	}
}

func TestConcurrentEvaluateConsumesOneRecycleReason(t *testing.T) {
	useV2Fixtures(t)
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })
	var ended, recycled atomic.Int32
	s.OnEnd(func(string) { ended.Add(1) })
	s.OnRecycle(func(string) { recycled.Add(1) })
	e, _, _ := newTestEvaluator(t, testNow, v2SnapshotBundle(t, testNow, 42, v2Identities()), s)

	sid, err := s.Create(Subject{UserID: "u-alice", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(SessionMaxAge + time.Second)

	const callers = 32
	start := make(chan struct{})
	results := make(chan ReasonCode, callers)
	var wg sync.WaitGroup
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			d, err := e.Evaluate(context.Background(), Request{Session: sid, Tool: "github.create_issue"})
			if err != nil {
				results <- "unexpected_error"
				return
			}
			results <- d.ReasonCode
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var revalidation, notFound int
	for reason := range results {
		switch reason {
		case ReasonSessionRevalidationRequired:
			revalidation++
		case ReasonSessionNotFound:
			notFound++
		default:
			t.Errorf("unexpected Evaluate reason %q", reason)
		}
	}
	if revalidation != 1 || notFound != callers-1 {
		t.Errorf("concurrent Evaluate reasons: revalidation=%d not_found=%d, want 1 and %d", revalidation, notFound, callers-1)
	}
	if ended.Load() != 1 || recycled.Load() != 1 {
		t.Errorf("recycle callbacks: onEnd=%d onRecycle=%d, want once each", ended.Load(), recycled.Load())
	}
}

func TestSessionsMaxAgeRecycleReason(t *testing.T) {
	useV2Fixtures(t)
	s := NewSessions()
	now := time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	s.SetNow(func() time.Time { return now })
	s.OnEnd(func(string) {})
	e, _, _ := newTestEvaluator(t, testNow, v2SnapshotBundle(t, testNow, 42, v2Identities()), s)

	sid, _ := s.Create(Subject{UserID: "u-alice", Status: StatusLinked})
	now = now.Add(SessionMaxAge + time.Second)

	// First call sees session_revalidation_required.
	d, err := e.Evaluate(context.Background(), Request{Session: sid, Tool: "github.create_issue"})
	if err != nil {
		t.Fatal(err)
	}
	if d.ReasonCode != ReasonSessionRevalidationRequired {
		t.Errorf("first Evaluate after max age: reasonCode %q, want %s", d.ReasonCode, ReasonSessionRevalidationRequired)
	}
	if d.Allow {
		t.Error("recycled session must deny")
	}

	// Second call sees session_not_found (recycled entry consumed).
	d, err = e.Evaluate(context.Background(), Request{Session: sid, Tool: "github.create_issue"})
	if err != nil {
		t.Fatal(err)
	}
	if d.ReasonCode != ReasonSessionNotFound {
		t.Errorf("second Evaluate after max age: reasonCode %q, want %s", d.ReasonCode, ReasonSessionNotFound)
	}

	// Connector grant also returns session_revalidation_required once.
	sid2, _ := s.Create(Subject{UserID: "u-bob", Status: StatusLinked})
	now = now.Add(SessionMaxAge + time.Second)
	g, _ := e.EvaluateConnector(context.Background(), Request{Session: sid2, Connector: &ConnectorTarget{ConnectorID: "c", Capability: "x"}})
	if g.ReasonCode != ReasonSessionRevalidationRequired {
		t.Errorf("EvaluateConnector after max age: reasonCode %q, want %s", g.ReasonCode, ReasonSessionRevalidationRequired)
	}
	g, _ = e.EvaluateConnector(context.Background(), Request{Session: sid2, Connector: &ConnectorTarget{ConnectorID: "c", Capability: "x"}})
	if g.ReasonCode != ReasonSessionNotFound {
		t.Errorf("EvaluateConnector second call: reasonCode %q, want %s", g.ReasonCode, ReasonSessionNotFound)
	}
}
