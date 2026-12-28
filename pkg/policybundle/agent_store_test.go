package policybundle

import (
	"os"
	"sync"
	"testing"
)

// The default agent is saved next to the policy state so that, after a start
// without the control plane, the seeded identity still carries the agent that
// policy decisions need. It is honoured only together with the bundle it
// belongs to: same installation, organization and workspace.

func audienceFixture() Audience {
	return Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-fixture-0001"}
}

func activatedStore(t *testing.T) (*Store, string) {
	t.Helper()
	dir := t.TempDir()
	store, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	inst, org, ws := audience()
	if _, err := store.Activate(fixtureBundle(t), inst, org, ws, fixtureNow()); err != nil {
		t.Fatal(err)
	}
	return store, dir
}

func TestSavedAgentRoundTripsForMatchingAudience(t *testing.T) {
	store, dir := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "agent-default", []string{"agent-default", "agent-two"}); err != nil {
		t.Fatalf("SaveDefaultAgent: %v", err)
	}

	// A fresh Store over the same directory (a restart) must read it back.
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	got, agents, ok := reopened.SavedAgentForBundle(audienceFixture())
	if !ok {
		t.Fatal("SavedAgentForBundle ok=false, want the saved agent")
	}
	if got != "agent-default" {
		t.Fatalf("default agent = %q, want %q", got, "agent-default")
	}
	if len(agents) != 2 || agents[0] != "agent-default" || agents[1] != "agent-two" {
		t.Fatalf("agent set = %v, want [agent-default agent-two]", agents)
	}
}

func TestSavedAgentIgnoredForDifferentAudience(t *testing.T) {
	store, _ := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "agent-default", nil); err != nil {
		t.Fatal(err)
	}
	other := Audience{InstallationID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: "ws-other-0002"}
	if got, _, ok := store.SavedAgentForBundle(other); ok {
		t.Fatalf("SavedAgentForBundle for a different workspace ok=true (agent %q); a saved agent must not cross its audience", got)
	}
}

func TestSavedAgentMissingFileIsNotOK(t *testing.T) {
	store, _ := activatedStore(t)
	// Nothing saved yet — as for a file written by an older runtime.
	if _, _, ok := store.SavedAgentForBundle(audienceFixture()); ok {
		t.Fatal("SavedAgentForBundle ok=true with no saved agent; want ok=false so the request stays denied")
	}
}

func TestSavedAgentEmptyDefaultIsNotOK(t *testing.T) {
	store, _ := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "", []string{"agent-two"}); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := store.SavedAgentForBundle(audienceFixture()); ok {
		t.Fatal("SavedAgentForBundle ok=true with an empty default agent; want ok=false")
	}
}

func TestSavedAgentDamagedFileIsNotOK(t *testing.T) {
	store, dir := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "agent-default", nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.agentPath, []byte("{not json"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := store.SavedAgentForBundle(audienceFixture()); ok {
		t.Fatal("SavedAgentForBundle ok=true on a damaged file; a corrupt saved agent must leave the request denied")
	}
	_ = dir
}

func TestClearSavedAgentRemovesIt(t *testing.T) {
	store, dir := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "agent-default", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.ClearSavedAgent(); err != nil {
		t.Fatalf("ClearSavedAgent: %v", err)
	}
	if _, _, ok := store.SavedAgentForBundle(audienceFixture()); ok {
		t.Fatal("SavedAgentForBundle ok=true after ClearSavedAgent; the removed agent must not be seeded")
	}
	// Across a restart the file is really gone.
	reopened, err := OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok := reopened.SavedAgentForBundle(audienceFixture()); ok {
		t.Fatal("a reopened store still sees a cleared agent")
	}
}

func TestClearSavedAgentOnMissingFileIsNoError(t *testing.T) {
	store, _ := activatedStore(t)
	if err := store.ClearSavedAgent(); err != nil {
		t.Fatalf("ClearSavedAgent with no saved agent should be a no-op, got %v", err)
	}
}

// An older runtime does not know the sibling agent file; it must still read the
// policy state file. Saving the agent must not change state.json's shape, which
// is decoded strictly (unknown fields rejected).
func TestOlderRuntimeStillStrictDecodesStateAfterSavingAgent(t *testing.T) {
	store, _ := activatedStore(t)
	if err := store.SaveDefaultAgent(audienceFixture(), "agent-default", []string{"agent-default"}); err != nil {
		t.Fatal(err)
	}
	var ds diskState
	if err := readSecureFile(store.statePath, &ds); err != nil {
		t.Fatalf("state.json no longer strict-decodes after saving the agent (an older runtime would reject it): %v", err)
	}
	if ds.State != Active {
		t.Fatalf("decoded state = %s, want %s", ds.State, Active)
	}
}

// Concurrent savers and clearers (standing in for two processes on one state
// directory, which the file lock serializes) must never corrupt the file: a
// read always yields either a well-formed saved agent or nothing.
func TestSavedAgentConcurrentSaveAndClear(t *testing.T) {
	store, _ := activatedStore(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				_ = store.SaveDefaultAgent(audienceFixture(), "agent-default", []string{"agent-default"})
			} else {
				_ = store.ClearSavedAgent()
			}
			if id, _, ok := store.SavedAgentForBundle(audienceFixture()); ok && id != "agent-default" {
				t.Errorf("read a corrupt saved agent %q", id)
			}
		}(i)
	}
	wg.Wait()
}
