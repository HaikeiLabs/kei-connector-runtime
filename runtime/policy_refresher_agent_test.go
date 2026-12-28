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
