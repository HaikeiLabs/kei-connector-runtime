package runtime_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// activateFixtureBundle writes a valid bundle for the fixture audience into a
// fresh state directory and returns it.
func activateFixtureBundle(t *testing.T) (string, policybundle.Audience) {
	t.Helper()
	dir := t.TempDir()
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := store.Activate(unsignedExampleBundle(t, now), "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now); err != nil {
		t.Fatal(err)
	}
	return dir, policybundle.Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-fixture-0001"}
}

func runSeededRefresher(t *testing.T, dir string, whoami keiruntime.IdentityFunc) (seeds *[]*keiruntime.Identity, waits chan time.Duration, stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ticks := make(chan time.Time)
	waits = make(chan time.Duration, 16)
	seeds = &[]*keiruntime.Identity{}
	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		whoami,
		func(*keiruntime.Identity) error { return nil },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { *seeds = append(*seeds, id) }
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	stop = func() { cancel(); <-done }
	return seeds, waits, stop
}

// After a restart, seeding from the store must carry the saved default agent,
// so policy decisions continue instead of denying every call until the next
// whoami.
func TestSeedCarriesSavedDefaultAgent(t *testing.T) {
	dir, aud := activateFixtureBundle(t)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.SaveDefaultAgent(aud, "agent-default", []string{"agent-default", "agent-two"}); err != nil {
		t.Fatal(err)
	}

	var seeds []*keiruntime.Identity
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)
	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) { return nil, errors.New("whoami: control plane unreachable") },
		func(*keiruntime.Identity) error { return nil },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { seeds = append(seeds, id) }
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-waits
	cancel()
	<-done

	if len(seeds) == 0 || seeds[0] == nil {
		t.Fatal("no seed identity")
	}
	if seeds[0].AgentID != "agent-default" {
		t.Fatalf("seeded AgentID = %q, want %q", seeds[0].AgentID, "agent-default")
	}
	if len(seeds[0].AgentIDs) != 2 {
		t.Fatalf("seeded AgentIDs = %v, want two", seeds[0].AgentIDs)
	}
}

// Without a saved agent (a file written by an older runtime), the seed stays
// agentless — the request remains denied until whoami resolves, exactly as
// before the fix.
func TestSeedWithoutSavedAgentStaysAgentless(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	seeds, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) { return nil, errors.New("whoami down") })
	<-waits
	stop()
	if len(*seeds) == 0 || (*seeds)[0] == nil {
		t.Fatal("no seed identity")
	}
	if (*seeds)[0].AgentID != "" {
		t.Fatalf("seeded AgentID = %q, want empty with no saved agent", (*seeds)[0].AgentID)
	}
}

// A saved agent bound to a different audience must not be used with this
// bundle: the seed stays agentless.
func TestSeedIgnoresSavedAgentOfDifferentAudience(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	wrong := policybundle.Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-other-0002"}
	if err := store.SaveDefaultAgent(wrong, "agent-elsewhere", nil); err != nil {
		t.Fatal(err)
	}
	seeds, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) { return nil, errors.New("whoami down") })
	<-waits
	stop()
	if len(*seeds) == 0 || (*seeds)[0] == nil {
		t.Fatal("no seed identity")
	}
	if (*seeds)[0].AgentID != "" {
		t.Fatalf("seeded AgentID = %q, want empty for a mismatched saved agent", (*seeds)[0].AgentID)
	}
}

// After a start without the control plane, the refresher retries the identity
// request after a second or two with backoff, not after the full poll
// interval, and the retry gap never collapses below a second (it must not
// hammer a rate limit).
func TestOfflineStartRetriesFastWithBackoff(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	_, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) { return nil, errors.New("whoami: 429 rate limited") })
	first := <-waits
	if first >= 30*time.Second {
		t.Fatalf("first retry wait = %s, want a fast retry (a second or two), not the poll interval", first)
	}
	if first < time.Second {
		t.Fatalf("first retry wait = %s, want at least a second so a 429 is not hammered", first)
	}
	stop()
}

// A successful whoami returning the installation's default agent saves that
// agent next to the bundle, so a later restart can seed it. This also covers
// the agent changing while the runtime was offline: the new agent is saved.
func TestWhoamiSuccessSavesDefaultAgent(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	ws := "ws-fixture-0001"
	seeds, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{
				ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws,
				AgentID: "agent-live", AgentIDs: []string{"agent-live"},
			}, nil
		})
	// Let the first loop iteration run (whoami succeeds, sync runs, then it
	// waits), which gives the save a chance to happen.
	<-waits
	stop()
	_ = seeds

	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, _, ok := store.SavedAgentForBundle(policybundle.Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-fixture-0001"})
	if !ok || got != "agent-live" {
		t.Fatalf("saved agent = (%q, ok=%v), want (agent-live, true) after a successful whoami", got, ok)
	}
}

// When whoami succeeds immediately (a healthy start), the loop waits the
// normal poll interval; the fast retry applies only while the control plane is
// unreachable.
func TestHealthyStartUsesPollIntervalNotFastRetry(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	ws := "ws-fixture-0001"
	_, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws, AgentID: "agent-live"}, nil
		})
	first := <-waits
	stop()
	if first < 30*time.Second {
		t.Fatalf("healthy-start wait = %s, want the poll interval (>=30s), not a fast retry", first)
	}
}

// presaveAgent saves an agent for an audience into the store's directory.
func presaveAgent(t *testing.T, dir string, aud policybundle.Audience, agentID string) {
	t.Helper()
	st, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveDefaultAgent(aud, agentID, []string{agentID}); err != nil {
		t.Fatal(err)
	}
}

func fixtureAud() policybundle.Audience {
	return policybundle.Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-fixture-0001"}
}

func savedAgentOf(t *testing.T, dir string, aud policybundle.Audience) (string, bool) {
	t.Helper()
	st, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, _, ok := st.SavedAgentForBundle(aud)
	return id, ok
}

// THE REPORTED HOLE: the default agent is unassigned in the control plane.
// whoami answers an identity with no agent; the saved agent must be cleared so
// that a later start without the control plane does not seed the stale agent
// and permit calls the control plane would now deny.
func TestReconcileClearsSavedAgentWhenIdentityHasNone(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	presaveAgent(t, dir, fixtureAud(), "agent-old")
	ws := "ws-fixture-0001"
	_, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws}, nil // no AgentID
		})
	<-waits
	stop()
	if id, ok := savedAgentOf(t, dir, fixtureAud()); ok {
		t.Fatalf("saved agent = %q after the control plane reported no agent; it must be cleared", id)
	}
}

// A different agent is assigned: the saved agent must become the new one.
func TestReconcileUpdatesSavedAgentToTheNewOne(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	presaveAgent(t, dir, fixtureAud(), "agent-old")
	ws := "ws-fixture-0001"
	_, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws, AgentID: "agent-new", AgentIDs: []string{"agent-new"}}, nil
		})
	<-waits
	stop()
	if id, ok := savedAgentOf(t, dir, fixtureAud()); !ok || id != "agent-new" {
		t.Fatalf("saved agent = (%q, ok=%v), want agent-new", id, ok)
	}
}

// Reconciliation follows the identity answer, not the bundle sync: even when
// the bundle sync fails, a no-agent answer still clears the saved agent.
func TestReconcileClearsEvenWhenSyncFails(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	presaveAgent(t, dir, fixtureAud(), "agent-old")
	ws := "ws-fixture-0001"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)
	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws}, nil
		},
		func(*keiruntime.Identity) error { return errors.New("sync: bundle endpoint down") },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-waits
	cancel()
	<-done
	if id, ok := savedAgentOf(t, dir, fixtureAud()); ok {
		t.Fatalf("saved agent = %q; a no-agent answer must clear it even when sync fails", id)
	}
}

// Installation moved to another workspace: the saved agent rebinds to the new
// audience, and the old audience no longer resolves it.
func TestReconcileRebindsOnWorkspaceMove(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	presaveAgent(t, dir, fixtureAud(), "agent-old")
	newWS := "ws-fixture-0002"
	_, waits, stop := runSeededRefresher(t, dir,
		func() (*keiruntime.Identity, error) {
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &newWS, AgentID: "agent-moved", AgentIDs: []string{"agent-moved"}}, nil
		})
	<-waits
	stop()
	if _, ok := savedAgentOf(t, dir, fixtureAud()); ok {
		t.Fatal("old-workspace audience still resolves a saved agent after a move")
	}
	newAud := policybundle.Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: newWS}
	if id, ok := savedAgentOf(t, dir, newAud); !ok || id != "agent-moved" {
		t.Fatalf("new-workspace saved agent = (%q, ok=%v), want agent-moved", id, ok)
	}
}

// Installation revoked (or a 401/403 the client treats as revocation): the
// saved agent is cleared, so a later offline start cannot seed it.
func TestReconcileClearsSavedAgentOnRevocation(t *testing.T) {
	dir, _ := activateFixtureBundle(t)
	presaveAgent(t, dir, fixtureAud(), "agent-old")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)
	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) { return nil, errors.New("whoami: 403 installation revoked") },
		func(*keiruntime.Identity) error { return nil },
		func(error) bool { return true }, // treat the error as revocation
		func() {},                        // revoke state
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-waits
	cancel()
	<-done
	if id, ok := savedAgentOf(t, dir, fixtureAud()); ok {
		t.Fatalf("saved agent = %q after revocation; it must be cleared", id)
	}
}
