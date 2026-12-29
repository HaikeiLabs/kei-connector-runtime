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
	if !s.Exists(linked) {
		t.Fatal("ordinary session Exists lost the active Unknown session")
	}
	if got, ok := s.selectProvenanceSnapshot(linked); ok || got != (SessionProvenanceSnapshot{}) {
		t.Fatalf("default session provenance = (%+v, %t), want non-selectable Unknown", got, ok)
	}

	// A service-principal session is not made human evidence by resolver
	// refusal. Source and ExternalID are intentionally not evidence inputs.
	sp := &fixedTrustedHumanEvidence{ok: false, evidence: RootHumanSessionEvidence{HumanID: "should-not-leak"}}
	id, err := s.createWithEvidence(Subject{SubjectKind: "service_principal", Source: "discord", ExternalID: "caller-value", Status: StatusPending}, false, sp)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.selectProvenanceSnapshot(id); ok || got != (SessionProvenanceSnapshot{}) {
		t.Fatalf("refused resolver provenance = (%+v, %t), want non-selectable Unknown", got, ok)
	}
	if sp.calls != 0 {
		t.Fatalf("resolver called %d times for an ineligible service-principal/pending subject, want zero", sp.calls)
	}
	if sp.candidate != (TrustedHumanSessionCandidate{}) {
		t.Fatalf("resolver received ineligible candidate: %+v", sp.candidate)
	}

	// Even an affirmative resolver response without all minimized bindings is
	// Unknown; malformed/partial evidence cannot become a usable snapshot.
	partial := &fixedTrustedHumanEvidence{ok: true, evidence: RootHumanSessionEvidence{HumanID: "human-1", AgentID: "agent-1"}}
	partialID, err := s.createWithEvidence(Subject{UserID: "human-1", AgentID: "agent-1", Source: "discord", ExternalID: "chat-1", Status: StatusLinked}, false, partial)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.selectProvenanceSnapshot(partialID); ok || got != (SessionProvenanceSnapshot{}) {
		t.Fatalf("partial evidence provenance = (%+v, %t), want non-selectable Unknown", got, ok)
	}
	if partial.calls != 1 {
		t.Fatalf("partial-evidence resolver calls = %d, want one", partial.calls)
	}
}

func TestSessionProvenanceRejectsMaliciousOrIneligibleResolverEvidence(t *testing.T) {
	goodEvidence := RootHumanSessionEvidence{HumanID: "human-1", WorkspaceID: "workspace-1", AgentID: "agent-1", InstallationID: "installation-1"}
	tests := []struct {
		name     string
		subject  Subject
		pinned   bool
		evidence RootHumanSessionEvidence
		calls    int
	}{
		{name: "pending", subject: Subject{UserID: "human-1", AgentID: "agent-1", Status: StatusPending}, evidence: goodEvidence},
		{name: "service principal", subject: Subject{UserID: "human-1", AgentID: "agent-1", SubjectKind: "service_principal", Status: StatusLinked}, evidence: goodEvidence},
		{name: "empty agent", subject: Subject{UserID: "human-1", Source: "discord", ExternalID: "chat-1", Status: StatusLinked}, evidence: goodEvidence},
		{name: "generic legacy", subject: Subject{UserID: "human-1", AgentID: "agent-1", Status: StatusLinked}, evidence: goodEvidence},
		{name: "owner pinned", subject: Subject{UserID: "human-1", AgentID: "agent-1", Source: "installation_owner", Status: StatusLinked}, pinned: true, evidence: goodEvidence},
		{name: "owner marker", subject: Subject{UserID: "human-1", AgentID: "agent-1", Source: "installation_owner", Status: StatusLinked}, evidence: goodEvidence},
		{name: "CLI", subject: Subject{UserID: "human-1", AgentID: "agent-1", Source: "cli", Status: StatusLinked}, evidence: goodEvidence},
		{name: "mismatched human", subject: Subject{UserID: "human-1", AgentID: "agent-1", Source: "discord", ExternalID: "chat-1", Status: StatusLinked}, evidence: RootHumanSessionEvidence{HumanID: "other-human", WorkspaceID: "workspace-1", AgentID: "agent-1", InstallationID: "installation-1"}, calls: 1},
		{name: "mismatched agent", subject: Subject{UserID: "human-1", AgentID: "agent-1", Source: "discord", ExternalID: "chat-1", Status: StatusLinked}, evidence: RootHumanSessionEvidence{HumanID: "human-1", WorkspaceID: "workspace-1", AgentID: "other-agent", InstallationID: "installation-1"}, calls: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := NewSessions()
			resolver := &fixedTrustedHumanEvidence{ok: true, evidence: tc.evidence}
			id, err := s.createWithEvidence(tc.subject, tc.pinned, resolver)
			if err != nil {
				t.Fatal(err)
			}
			if got, ok := s.selectProvenanceSnapshot(id); ok || got != (SessionProvenanceSnapshot{}) {
				t.Fatalf("untrusted/ineligible evidence produced selectable provenance (%+v, %t)", got, ok)
			}
			if resolver.calls != tc.calls {
				t.Fatalf("resolver calls = %d, want %d", resolver.calls, tc.calls)
			}
		})
	}
}

func TestSessionProvenanceSnapshotWinsForExactGeneration(t *testing.T) {
	s := NewSessions()
	resolver := &fixedTrustedHumanEvidence{ok: true, evidence: RootHumanSessionEvidence{
		HumanID: "human-1", WorkspaceID: "workspace-1", AgentID: "agent-1", InstallationID: "installation-1",
	}}
	id, err := s.createWithEvidence(Subject{UserID: "human-1", AgentID: "agent-1", Status: StatusLinked, Source: "caller-source", ExternalID: "caller-id", Token: "must-not-escape", Enrollment: []byte(`{"secret":"must-not-escape"}`)}, false, resolver)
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
	if got := s.revokeIf(func(sub Subject) bool { return sub.UserID == "human-1" }); len(got) != 1 || got[0] != id {
		t.Fatalf("revokeIf = %v, want session %q", got, id)
	}
	entryValue, found := s.byID.Load(id)
	if !found {
		t.Fatal("revoked session unexpectedly removed")
	}
	entry := entryValue.(*idSession)
	entry.mu.RLock()
	cleared := entry.provenance == sessionProvenanceUnknown && entry.rootEvidence == (RootHumanSessionEvidence{})
	entry.mu.RUnlock()
	if !cleared {
		t.Fatal("revocation retained session provenance evidence")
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
	id, err := s.createWithEvidence(Subject{UserID: "human-1", AgentID: "agent-1", Source: "discord", ExternalID: "chat-1", Status: StatusLinked}, false, resolver)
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
		if snap, ok := s.selectProvenanceSnapshot(id); ok && (!snap.Known || snap.HumanID != "human-1") {
			t.Errorf("live evidence-bearing generation selected invalid snapshot: %+v", snap)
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
	if got, ok := s.selectProvenanceSnapshot(id); ok || got != (SessionProvenanceSnapshot{}) {
		t.Fatalf("replacement generation provenance = (%+v, %t), want non-selectable Unknown", got, ok)
	}
}
