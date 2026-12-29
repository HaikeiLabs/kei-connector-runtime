package runtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

func TestLocalPDPRefreshesIdentityForSameInstallationWorkspaceMove(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	bundle := unsignedExampleBundle(t, now)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(bundle, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now); err != nil {
		t.Fatal(err)
	}
	movedBundle := replaceBundleWorkspace(t, bundle, "ws-fixture-0002")
	if _, err := store.Activate(movedBundle, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0002", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	local := keiruntime.NewLocalPDP(connectorruntime.Config{RuntimeStateDir: dir}, nil)
	defer local.Close()
	oldWorkspace := "ws-fixture-0001"
	local.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &oldWorkspace})
	var resolutions atomic.Int32
	newWorkspace := "ws-fixture-0002"
	local.SetIdentityResolver(func(context.Context) (*keiruntime.Identity, error) {
		resolutions.Add(1)
		return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &newWorkspace}, nil
	})
	sessionID, err := local.Sessions.Create(pdp.Subject{UserID: "user-1", Status: pdp.StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	grant, _, err := local.AuthorizeConnector(context.Background(), pdp.Request{Session: sessionID, Connector: &pdp.ConnectorTarget{ConnectorID: "connector-1", Capability: "read"}})
	if err != nil {
		t.Fatal(err)
	}
	_, gotWorkspace, gotInstallation := local.AuditScope()
	if gotWorkspace != newWorkspace || gotInstallation != "inst-fixture-0001" || resolutions.Load() != 1 || grant.Decision.ReasonCode == pdp.ReasonPolicyBundleInvalid {
		t.Fatalf("refreshed scope = (%q, %q), decision = %+v, resolver calls = %d", gotWorkspace, gotInstallation, grant.Decision, resolutions.Load())
	}
}

// At start the refresher passes on the identity of the stored bundle, before or
// after another request has its answer. That identity names no features, and
// must not look like a control plane that has none.
func TestStoredIdentityLeavesTheFeaturesAlone(t *testing.T) {
	for name, storedFirst := range map[string]bool{"before the first answer": true, "after the first answer": false} {
		t.Run(name, func(t *testing.T) {
			dir, workspace := withBundle(t), "ws-fixture-0001"
			var features keiruntime.CatalogFeatures
			answer := &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &workspace, ContractFeatures: []string{keiruntime.FeatureTraceRefV1}}
			var refused error
			ask := features.UpdateFrom(func(context.Context) (*keiruntime.Identity, error) { return answer, refused })
			firstAnswer := func() {
				if _, err := ask(t.Context()); err != nil {
					t.Error(err)
				}
				answer, refused = nil, errUnreachable
			}
			local := keiruntime.NewLocalPDP(policyTestConfig("http://control-plane.example", dir), nil)
			defer local.Close()
			local.SetCatalogFeatures(&features)

			ctx, cancel := context.WithCancel(t.Context())
			r := keiruntime.NewPolicyRefresher(policyTestConfig("http://control-plane.example", dir),
				func() (*keiruntime.Identity, error) { return ask(ctx) },
				func(*keiruntime.Identity) error { return nil }, func(error) bool { return false }, func() {})
			stored := 0
			r.OnIdentity = func(id *keiruntime.Identity) {
				stored++
				local.SetIdentity(id)
				if storedFirst {
					firstAnswer()
				}
			}
			r.After = func(time.Duration) <-chan time.Time { cancel(); return nil }
			if !storedFirst {
				firstAnswer()
			}
			r.Run(ctx)
			if stored != 1 || !features.Has(keiruntime.FeatureTraceRefV1) {
				t.Errorf("%d identities passed on, feature kept: %v; want the stored one only, and the feature", stored, features.Has(keiruntime.FeatureTraceRefV1))
			}
		})
	}
}

// A bundle that moved to another workspace makes the PDP ask for the identity.
// The features of that answer replace the old workspace's.
func TestWorkspaceMoveTakesTheFeaturesOfItsAnswer(t *testing.T) {
	traceRef := []string{keiruntime.FeatureTraceRefV1}
	for name, tc := range map[string]struct{ before, after []string }{
		"without the feature": {traceRef, nil},
		"with the feature":    {nil, traceRef},
	} {
		t.Run(name, func(t *testing.T) {
			dir, oldWorkspace, newWorkspace := withBundle(t), "ws-fixture-0000", "ws-fixture-0001"
			var features keiruntime.CatalogFeatures
			features.Set(tc.before)
			local := keiruntime.NewLocalPDP(policyTestConfig("http://control-plane.example", dir), nil)
			defer local.Close()
			local.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &oldWorkspace})
			local.SetIdentityResolver(features.UpdateFrom(func(context.Context) (*keiruntime.Identity, error) {
				return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &newWorkspace, ContractFeatures: tc.after}, nil
			}))
			sessionID, err := local.Sessions.Create(pdp.Subject{UserID: "user-1", Status: pdp.StatusLinked})
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := local.AuthorizeConnector(t.Context(), pdp.Request{Session: sessionID, Connector: &pdp.ConnectorTarget{ConnectorID: "connector-1", Capability: "read"}}); err != nil {
				t.Fatal(err)
			}
			_, workspace, _ := local.AuditScope()
			if got := features.Has(keiruntime.FeatureTraceRefV1); workspace != newWorkspace || got != (tc.after != nil) {
				t.Errorf("workspace %s, feature %v; want %s, %v", workspace, got, newWorkspace, tc.after != nil)
			}
		})
	}
}

func TestLocalPDPDoesNotFollowDifferentInstallationBundle(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	bundle := unsignedExampleBundle(t, now)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(bundle, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now); err != nil {
		t.Fatal(err)
	}
	different := replaceBundleAudience(t, bundle, "inst-other-0001", "org-fixture-0001", "ws-fixture-0002")
	if _, err := store.Activate(different, "inst-other-0001", "org-fixture-0001", "ws-fixture-0002", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}

	local := keiruntime.NewLocalPDP(connectorruntime.Config{RuntimeStateDir: dir}, nil)
	defer local.Close()
	workspace := "ws-fixture-0001"
	local.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &workspace})
	var resolutions atomic.Int32
	local.SetIdentityResolver(func(context.Context) (*keiruntime.Identity, error) {
		resolutions.Add(1)
		return &keiruntime.Identity{ID: "inst-other-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0002")}, nil
	})
	sessionID, err := local.Sessions.Create(pdp.Subject{UserID: "user-1", Status: pdp.StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	grant, _, err := local.AuthorizeConnector(context.Background(), pdp.Request{Session: sessionID, Connector: &pdp.ConnectorTarget{ConnectorID: "connector-1", Capability: "read"}})
	if err != nil {
		t.Fatal(err)
	}
	_, gotWorkspace, gotInstallation := local.AuditScope()
	if gotWorkspace != workspace || gotInstallation != "inst-fixture-0001" || resolutions.Load() != 0 || grant.Decision.ReasonCode != pdp.ReasonPolicyBundleInvalid {
		t.Fatalf("identity crossed installation boundary or mismatch was not denied: decision = %+v, scope = (%q, %q), resolver calls = %d", grant.Decision, gotWorkspace, gotInstallation, resolutions.Load())
	}
}

func replaceBundleWorkspace(t *testing.T, bundle []byte, workspace string) []byte {
	t.Helper()
	return replaceBundleAudience(t, bundle, "inst-fixture-0001", "org-fixture-0001", workspace)
}

func replaceBundleAudience(t *testing.T, bundle []byte, installation, org, workspace string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(bundle, &doc); err != nil {
		t.Fatal(err)
	}
	doc["audience"] = map[string]any{"installation_id": installation, "org_id": org, "workspace_id": workspace}
	policySet := doc["policy_set"].(map[string]any)
	policySet["org_id"], policySet["workspace_id"] = org, workspace
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestStartPolicyRefresherNoopWhenNotRuntime(t *testing.T) {
	stop := keiruntime.StartPolicyRefresher(
		context.Background(),
		fakePolicyConfig{isRuntime: false},
		func() (*keiruntime.Identity, error) { t.Error("whoami called"); return nil, nil },
		func(*keiruntime.Identity) error { t.Error("sync called"); return nil },
		nil, nil, nil, nil,
	)
	stop() // must not block
}

func TestPolicyBootstrapEventSuccessFailureAndRedaction(t *testing.T) {
	now := time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC)
	success := keiruntime.PolicyBootstrapEvent(nil, 42, "sha256:abc", "dev", "run-1", now)
	if success.EventType != "policy_bundle_bootstrap" || success.Outcome != keiruntime.HeartbeatOK || success.Attrs["bundle_version"] != "42" || success.Attrs["bundle_digest"] != "sha256:abc" {
		t.Fatalf("success event = %+v", success)
	}
	secretError := errors.New("provider body contains private-token-123")
	failure := keiruntime.PolicyBootstrapEvent(secretError, 0, "", "dev", "run-1", now)
	encoded, err := json.Marshal(failure)
	if err != nil {
		t.Fatal(err)
	}
	if failure.Outcome != keiruntime.HeartbeatCatalogError || failure.Attrs["reason_code"] != "policy_sync_failed" || strings.Contains(string(encoded), "private-token-123") || strings.Contains(string(encoded), secretError.Error()) {
		t.Fatalf("failure event was unsafe or incomplete: %s", encoded)
	}
}

func TestPolicyBootstrapCallbackRunsExactlyOnce(t *testing.T) {
	secret := errors.New("provider payload and bearer secret must not be audited")
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "success"},
		{name: "failure", err: secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			whoami := func() (*keiruntime.Identity, error) {
				return &keiruntime.Identity{ID: "id", OrgID: "org", WorkspaceID: strPtr("ws")}, nil
			}
			syncFn := func(*keiruntime.Identity) error { return tc.err }
			stop := keiruntime.StartPolicyRefresher(ctx, fakePolicyConfig{isRuntime: true, policyState: t.TempDir()}, whoami, syncFn, nil, nil, nil, nil,
				keiruntime.WithBootstrapResult(func(err error) {
					calls.Add(1)
					if err != tc.err {
						t.Errorf("callback error = %v, want %v", err, tc.err)
					}
					cancel()
				}),
			)
			stop()
			if got := calls.Load(); got != 1 {
				t.Fatalf("bootstrap callback calls = %d, want exactly one", got)
			}
		})
	}
}

func TestStartPolicyRefresherStopCancels(t *testing.T) {
	catalog := &fakePolicyCatalog{body: unsignedExampleBundle(t, time.Now().UTC())}
	server := httptest.NewServer(catalog)
	defer server.Close()
	dir := t.TempDir()
	cfg := policyTestConfig(server.URL, dir)

	whoami := func() (*keiruntime.Identity, error) {
		return &keiruntime.Identity{ID: "test-id", OrgID: "test-org", WorkspaceID: strPtr("test-ws")}, nil
	}
	syncFn := func(identity *keiruntime.Identity) error {
		return connectorruntime.SyncPolicyBundle(context.Background(), cfg, &connectorruntime.RuntimeIdentity{
			ID: identity.ID, OrgID: identity.OrgID, WorkspaceID: identity.WorkspaceID,
		}, 10*time.Second)
	}

	stop := keiruntime.StartPolicyRefresher(
		context.Background(), cfg, whoami, syncFn,
		connectorruntime.IsRuntimeRevocation,
		func() { connectorruntime.RevokePolicyState(cfg) },
		nil, nil,
	)

	// Stop should not block indefinitely.
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not complete before timeout")
	}
}

// ---------------------------------------------------------------
// Offline-start seed from persisted bundle
// ---------------------------------------------------------------

// TestPolicyRefresherOfflineStartSeedsIdentityFromValidBundle verifies that
// when a valid bundle exists on disk and the control plane is unreachable at
// startup, the refresher seeds identity from the persisted state. whoami
// failing does not block the loop; the seeded identity is used for policy
// decisions.
func TestPolicyRefresherOfflineStartSeedsIdentityFromValidBundle(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	// Activate a valid bundle on disk.
	bundleBytes := unsignedExampleBundle(t, now)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Activate(bundleBytes, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now)
	if err != nil {
		t.Fatal(err)
	}

	var seedIdentity *keiruntime.Identity
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)

	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) {
			return nil, errors.New("whoami: control plane unreachable")
		},
		func(*keiruntime.Identity) error { return nil }, // sync no-op
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { seedIdentity = id }

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	// Wait for the loop to compute its first poll interval (→ seed has fired).
	<-waits

	// Verify identity was seeded from the bundle's audience.
	if seedIdentity == nil {
		t.Fatal("OnIdentity was not called; expected seed from persisted bundle")
	}
	if seedIdentity.ID != "inst-fixture-0001" {
		t.Fatalf("seeded identity ID = %q, want %q", seedIdentity.ID, "inst-fixture-0001")
	}
	if seedIdentity.OrgID != "org-fixture-0001" {
		t.Fatalf("seeded identity OrgID = %q, want %q", seedIdentity.OrgID, "org-fixture-0001")
	}
	if seedIdentity.WorkspaceID == nil || *seedIdentity.WorkspaceID != "ws-fixture-0001" {
		t.Fatalf("seeded identity WorkspaceID = %v, want %q", seedIdentity.WorkspaceID, "ws-fixture-0001")
	}
	// AgentID is not persisted; must be empty.
	if seedIdentity.AgentID != "" {
		t.Fatalf("seeded identity AgentID = %q, want empty", seedIdentity.AgentID)
	}

	// Verify the store still holds a valid bundle.
	st, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	status, err := st.Status(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != policybundle.Active && status.State != policybundle.Stale {
		t.Fatalf("bundle state = %s, want Active or Stale", status.State)
	}

	cancel()
	<-done
}

// TestPolicyRefresherOfflineStartExpiredBundleSeedsIdentity verifies that even
// when the persisted bundle has expired, the refresher seeds identity from the
// store. The evaluator constructed from an expired store will deny with
// policy_bundle_expired, which is the correct fail-closed behaviour.
func TestPolicyRefresherOfflineStartExpiredBundleSeedsIdentity(t *testing.T) {
	// Activate a bundle 13 hours ago so it is already expired.
	past := time.Now().UTC().Add(-13 * time.Hour)
	dir := t.TempDir()

	bundleBytes := unsignedExampleBundle(t, past)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Activate(bundleBytes, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", past)
	if err != nil {
		t.Fatal(err)
	}

	var seedIdentity *keiruntime.Identity
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)

	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) {
			return nil, errors.New("whoami: control plane unreachable")
		},
		func(*keiruntime.Identity) error { return nil },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { seedIdentity = id }

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-waits

	// Identity should still be seeded from the expired store.
	if seedIdentity == nil {
		t.Fatal("OnIdentity was not called; expected seed from expired bundle")
	}
	if seedIdentity.ID != "inst-fixture-0001" {
		t.Fatalf("seeded identity ID = %q, want %q", seedIdentity.ID, "inst-fixture-0001")
	}

	// Verify the bundle is now expired.
	st, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	status, err := st.Status(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != policybundle.Expired {
		t.Fatalf("bundle state = %s, want %s", status.State, policybundle.Expired)
	}

	cancel()
	<-done
}

// TestPolicyRefresherOfflineStartInvalidBundleSeedsIdentity verifies that even
// when the persisted bundle is missing (tampered / corrupted), the refresher
// seeds identity from the state file's audience. The evaluator will deny with
// policy_bundle_invalid, which is the correct fail-closed behaviour.
func TestPolicyRefresherOfflineStartInvalidBundleSeedsIdentity(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	// Activate a valid bundle, then delete the bundle payload file so that
	// the next OpenStore+reload sets the state to Invalid.
	bundleBytes := unsignedExampleBundle(t, now)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Activate(bundleBytes, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now)
	if err != nil {
		t.Fatal(err)
	}

	// Remove bundle.json — the store's persistCipher prevents direct
	// tampering, so deletion is the cleanest way to force Invalid state.
	bundlePath := filepath.Join(dir, "policy", "bundle.json")
	if err := os.Remove(bundlePath); err != nil {
		t.Fatal(err)
	}

	var seedIdentity *keiruntime.Identity
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)

	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) {
			return nil, errors.New("whoami: control plane unreachable")
		},
		func(*keiruntime.Identity) error { return nil },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { seedIdentity = id }

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()
	<-waits

	// Identity should still be seeded — the state file still has the
	// audience even though the bundle payload is gone.
	if seedIdentity == nil {
		t.Fatal("OnIdentity was not called; expected seed from store with missing bundle")
	}
	if seedIdentity.ID != "inst-fixture-0001" {
		t.Fatalf("seeded identity ID = %q, want %q", seedIdentity.ID, "inst-fixture-0001")
	}

	// Verify the store reports Invalid.
	st, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	status, err := st.Status(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if status.State != policybundle.Invalid {
		t.Fatalf("bundle state = %s, want %s", status.State, policybundle.Invalid)
	}

	cancel()
	<-done
}

// TestPolicyRefresherOfflineStartWhoamiRefreshAfterSeed verifies that a
// successful whoami call after seeding from the store refreshes the identity.
// This ensures no regression in the normal refresh path.
func TestPolicyRefresherOfflineStartWhoamiRefreshAfterSeed(t *testing.T) {
	now := time.Now().UTC()
	dir := t.TempDir()

	// Activate a valid bundle on disk.
	bundleBytes := unsignedExampleBundle(t, now)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.Activate(bundleBytes, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now)
	if err != nil {
		t.Fatal(err)
	}

	var identities []*keiruntime.Identity
	whoamiCalls := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ticks := make(chan time.Time)
	waits := make(chan time.Duration, 8)

	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://cp-unreachable.example", dir),
		func() (*keiruntime.Identity, error) {
			whoamiCalls++
			// First whoami call fails; subsequent calls succeed.
			if whoamiCalls == 1 {
				return nil, errors.New("whoami: first attempt fails")
			}
			return &keiruntime.Identity{
				ID:          "refreshed-id-001",
				OrgID:       "refreshed-org-001",
				WorkspaceID: strPtr("refreshed-ws-001"),
				AgentID:     "agent-001",
			}, nil
		},
		func(*keiruntime.Identity) error { return nil },
		nil, func() {},
	)
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { waits <- d; return ticks }
	r.OnIdentity = func(id *keiruntime.Identity) { identities = append(identities, id) }

	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	// Wait for the loop to be ready for its first tick.
	<-waits

	// Advance one loop iteration: whoami fails (call 1), sync runs with
	// the seeded identity, then the loop waits for the next tick.
	ticks <- time.Now()
	<-waits // the loop is back waiting for another tick

	// Advance a second iteration: whoami succeeds (call 2), refreshes
	// identity, OnIdentity fires with the refreshed identity.
	ticks <- time.Now()
	<-waits

	cancel()
	<-done

	// identities[0] is the seed from the store.
	if len(identities) < 2 {
		t.Fatalf("OnIdentity was called %d times, want at least 2 (seed + refresh)", len(identities))
	}

	seed := identities[0]
	if seed.ID != "inst-fixture-0001" {
		t.Fatalf("seed identity ID = %q, want %q", seed.ID, "inst-fixture-0001")
	}

	// identities[1] should be the refreshed identity.
	refresh := identities[1]
	if refresh.ID != "refreshed-id-001" {
		t.Fatalf("refreshed identity ID = %q, want %q", refresh.ID, "refreshed-id-001")
	}
	if refresh.AgentID != "agent-001" {
		t.Fatalf("refreshed identity AgentID = %q, want %q", refresh.AgentID, "agent-001")
	}
}

// fakePolicyConfig is a PolicyConfig that satisfies the interface for testing.
type fakePolicyConfig struct {
	isRuntime    bool
	policyState  string
	token        string
	controlPlane string
}

func (f fakePolicyConfig) PolicyStateDir() string     { return f.policyState }
func (f fakePolicyConfig) Token() string              { return f.token }
func (f fakePolicyConfig) TokenSource() string        { return "" }
func (f fakePolicyConfig) ControlPlaneURL() string    { return f.controlPlane }
func (f fakePolicyConfig) IsProduction() bool         { return false }
func (f fakePolicyConfig) Validate() error            { return nil }
func (f fakePolicyConfig) IsRuntime() bool            { return f.isRuntime }
func (f fakePolicyConfig) PolicyAuditPath() string    { return "" }
func (f fakePolicyConfig) PolicyAuditMaxBytes() int64 { return 0 }
