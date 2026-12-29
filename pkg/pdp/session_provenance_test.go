package pdp

import (
	"sync"
	"testing"
	"time"
)

type fixedTrustedHumanEvidence struct {
	evidence  RootHumanSessionEvidence
	ok        bool
	calls     int
	candidate TrustedHumanSessionCandidate
}

func (r *fixedTrustedHumanEvidence) ResolveTrustedHumanSession(candidate TrustedHumanSessionCandidate) (RootHumanSessionEvidence, bool) {
	r.calls++
	r.candidate = candidate
	return r.evidence, r.ok
}

func TestSessionProvenanceUnknownByDefaultAndResolverFailClosed(t *testing.T) {
	s := NewSessions()
	linked, err := s.Create(Subject{UserID: "human-1", Status: StatusLinked})
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.selectProvenanceSnapshot(linked); !ok || got.Known {
		t.Fatalf("default session provenance = (%+v, %t), want active Unknown", got, ok)
	}

	// A service-principal session is not made human evidence by resolver
	// refusal. Source and ExternalID are intentionally not evidence inputs.
	sp := &fixedTrustedHumanEvidence{ok: false, evidence: RootHumanSessionEvidence{HumanID: "should-not-leak"}}
	id, err := s.createWithEvidence(Subject{SubjectKind: "service_principal", Source: "discord", ExternalID: "caller-value", Status: StatusPending}, false, sp)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.selectProvenanceSnapshot(id); !ok || got.Known || got.HumanID != "" {
		t.Fatalf("refused resolver provenance = (%+v, %t), want active Unknown", got, ok)
	}
	if sp.calls != 1 {
		t.Fatalf("resolver called %d times, want exactly once at creation", sp.calls)
	}
	if sp.candidate.UserID != "" || sp.candidate.SubjectKind != "service_principal" || sp.candidate.Status != StatusPending {
		t.Fatalf("unexpected resolver candidate: %+v", sp.candidate)
	}

	// Even an affirmative resolver response without all minimized bindings is
	// Unknown; malformed/partial evidence cannot become a usable snapshot.
	partial := &fixedTrustedHumanEvidence{ok: true, evidence: RootHumanSessionEvidence{HumanID: "human-1"}}
	partialID, err := s.createWithEvidence(Subject{UserID: "human-1", Status: StatusLinked}, false, partial)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.selectProvenanceSnapshot(partialID); !ok || got.Known {
		t.Fatalf("partial evidence provenance = (%+v, %t), want active Unknown", got, ok)
	}
}

func TestSessionProvenanceSnapshotWinsForExactGeneration(t *testing.T) {
	s := NewSessions()
	resolver := &fixedTrustedHumanEvidence{ok: true, evidence: RootHumanSessionEvidence{
		HumanID: "human-1", WorkspaceID: "workspace-1", AgentID: "agent-1", InstallationID: "installation-1",
	}}
	id, err := s.createWithEvidence(Subject{UserID: "human-1", Status: StatusLinked, Source: "caller-source", ExternalID: "caller-id", Token: "must-not-escape", Enrollment: []byte(`{"secret":"must-not-escape"}`)}, false, resolver)
	if err != nil {
		t.Fatal(err)
	}
	resolver.evidence = RootHumanSessionEvidence{HumanID: "changed-after-creation", WorkspaceID: "changed", AgentID: "changed", InstallationID: "changed"}
	got, ok := s.selectProvenanceSnapshot(id)
	if !ok || !got.Known || got.HumanID != "human-1" || got.WorkspaceID != "workspace-1" || got.AgentID != "agent-1" || got.InstallationID != "installation-1" {
		t.Fatalf("selected provenance = (%+v, %t)", got, ok)
	}
	if resolver.calls != 1 {
		t.Fatalf("resolver called %d times after repeated selection; want one creation-time call", resolver.calls)
	}
	if !s.EndID(id) {
		t.Fatal("EndID did not end evidence-bearing session")
	}
	if got, ok := s.selectProvenanceSnapshot(id); ok || got.Known {
		t.Fatalf("ended generation provenance = (%+v, %t), want absent", got, ok)
	}
}

func TestSessionProvenanceEndSelectionRaceDoesNotResurrectEvidence(t *testing.T) {
	s := NewSessions()
	resolver := &fixedTrustedHumanEvidence{ok: true, evidence: RootHumanSessionEvidence{
		HumanID: "human-1", WorkspaceID: "workspace-1", AgentID: "agent-1", InstallationID: "installation-1",
	}}
	id, err := s.createWithEvidence(Subject{UserID: "human-1", Status: StatusLinked}, false, resolver)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); <-start; s.EndID(id) }()
	go func() {
		defer wg.Done()
		<-start
		if snap, ok := s.selectProvenanceSnapshot(id); ok && !snap.Known {
			t.Errorf("live evidence-bearing generation selected Unknown snapshot: %+v", snap)
		}
	}()
	close(start)
	wg.Wait()
	if _, ok := s.selectProvenanceSnapshot(id); ok {
		t.Fatal("ended session generation remained selectable")
	}

	// A later generation under the same ID starts Unknown. A saved snapshot
	// from the ended generation cannot be rediscovered through the new entry.
	now := time.Now()
	fresh := &idSession{sub: Subject{UserID: "human-2", Status: StatusLinked}, startedAt: now.UnixNano()}
	fresh.lastUsed.Store(now.UnixNano())
	s.insert(id, fresh)
	if got, ok := s.selectProvenanceSnapshot(id); !ok || got.Known {
		t.Fatalf("replacement generation provenance = (%+v, %t), want active Unknown", got, ok)
	}
}
