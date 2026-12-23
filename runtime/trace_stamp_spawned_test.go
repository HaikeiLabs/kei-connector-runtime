package runtime

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/google/uuid"
)

// Spawned-harness fixtures. sess-pi-child is a harness an SDK agent spawned
// (eng spec spawned-harness-subagent §3): the SDK passed the three KEI_PARENT
// variables, so the hook spooled them as spawned_by. The child inherits the
// parent's KEI_SESSION_ID, so its records carry the parent's ks_ token. The
// parent session and run in spawned_by are the ones the daemon resolved for
// the SDK session, so the fixtures are built with spawnedRecord.
const (
	spawnedInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e5f"
	spawnedPiChildBase  = `"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-8","harness_kind":"pi","harness_registered":true,"harness_session_id":"sess-pi-child","session_id":"ks_shared","tool_use_id":"tu-9","phase":"pre","tool":"shell","args_digest":"sha256:spawn1","native_decision":"allow","observed_at":"2026-12-17T12:00:12Z"`
	spawnedClaudeBase   = `"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-9","harness_kind":"claude","harness_registered":true,"harness_session_id":"sess-claude-child","tool_use_id":"tu-10","phase":"pre","tool":"shell","args_digest":"sha256:spawn2","native_decision":"allow","observed_at":"2026-12-17T12:00:13Z"`
	spawnedSubagentPart = `,"agent_id":"sub-a1","agent_type":"Explore"`
)

// spawnedRecord wraps a record body with the spawned_by field for parent
// session parentSession and parent run parentRun, the IDs the daemon itself
// resolved for the SDK session.
func spawnedRecord(base, spawnedByJSON string) string {
	return "{" + base + spawnedByJSON + "}"
}

// spawnedRecordPlain is the same record without spawned_by: today's input,
// for the byte-for-byte compatibility comparison.
func spawnedRecordPlain(base string) string {
	return "{" + base + "}"
}

// spawnedFeatures advertises everything a spawned stamp needs.
func spawnedFeatures() *CatalogFeatures {
	return outcomeFeatures(FeatureTraceRefV1, FeatureSubagentFieldsV1, FeatureSpawnedRunsV1)
}

// stampSpawned resolves the parent SDK session first, as the SDK's decisions
// would have, then stamps raw with a stamper for ownInstallation.
func stampSpawned(t *testing.T, sessions *sessionid.Resolver, features FeatureSource, ownInstallation func() string, raw string) json.RawMessage {
	t.Helper()
	s, err := sessions.Resolve(sessionid.Request{KSToken: "ks_shared"})
	if err != nil {
		t.Fatalf("Resolve parent: %v", err)
	}
	if _, err := sessions.RunID(s.TraceSessionID, sessionid.RootRun); err != nil {
		t.Fatalf("RunID root: %v", err)
	}
	stamper := NewTraceStamper(sessions, features, WithInstallationSource(ownInstallation))
	return stamper.stampHarness(json.RawMessage(raw), true)
}

// spawnedByJSON builds the spawned_by field for the parent session and run
// the daemon itself resolved for the SDK session.
func spawnedByJSON(t *testing.T, sessions *sessionid.Resolver) string {
	t.Helper()
	s, err := sessions.Resolve(sessionid.Request{KSToken: "ks_shared"})
	if err != nil {
		t.Fatalf("Resolve parent: %v", err)
	}
	run, err := sessions.RunID(s.TraceSessionID, sessionid.RootRun)
	if err != nil {
		t.Fatalf("RunID root: %v", err)
	}
	return `,"spawned_by":{"installation_id":"` + spawnedInstallation + `","trace_session_id":"` + s.TraceSessionID.String() + `","agent_run_id":"` + run.String() + `"}`
}

func spawnedID(t *testing.T, raw json.RawMessage) *traceref.TraceRef {
	t.Helper()
	var got struct {
		Trace *traceref.TraceRef `json:"trace"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("stamped record: %v", err)
	}
	if got.Trace == nil {
		t.Fatalf("stamped record has no trace: %s", raw)
	}
	if err := got.Trace.Validate(); err != nil {
		t.Fatalf("stamped trace does not validate: %v", err)
	}
	return got.Trace
}

// flushedJSON is the record as the harness-audit flush mapper sends it: the
// one place "byte-for-byte today's output" is defined.
func flushedJSON(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	rec, ok := harnessAuditRecordFrom(raw)
	if !ok {
		t.Fatalf("flush mapper rejected %s", raw)
	}
	out, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal flushed record: %v", err)
	}
	return string(out)
}

// TestSpawnedHarnessJoinsTheParentSession: a spawned harness's hook records
// join their parent's trace session at a run keyed by the parent run, the
// harness kind and the hashed session reference (§5).
func TestSpawnedHarnessJoinsTheParentSession(t *testing.T) {
	sessions := sessionid.New()
	by := spawnedByJSON(t, sessions)
	out := stampSpawned(t, sessions, spawnedFeatures(), func() string { return spawnedInstallation }, spawnedRecord(spawnedPiChildBase, by))

	tr := spawnedID(t, out)
	parent, err := sessions.Resolve(sessionid.Request{KSToken: "ks_shared"})
	if err != nil {
		t.Fatalf("Resolve parent: %v", err)
	}
	root, err := sessions.RunID(parent.TraceSessionID, sessionid.RootRun)
	if err != nil {
		t.Fatalf("RunID root: %v", err)
	}
	if tr.TraceSessionID != parent.TraceSessionID {
		t.Fatalf("trace_session_id = %s, want the parent session %s", tr.TraceSessionID, parent.TraceSessionID)
	}
	if tr.Linkage != traceref.LinkageSpawned {
		t.Fatalf("linkage = %q, want %q", tr.Linkage, traceref.LinkageSpawned)
	}
	if tr.ParentAgentRunID == nil || *tr.ParentAgentRunID != root {
		t.Fatalf("parent_agent_run_id = %v, want the parent's root run %s", tr.ParentAgentRunID, root)
	}
	if tr.SpawnedByAgentRunID == nil || *tr.SpawnedByAgentRunID != root {
		t.Fatalf("spawned_by_agent_run_id = %v, want %s", tr.SpawnedByAgentRunID, root)
	}
	if tr.AgentRunID == uuid.Nil {
		t.Fatal("agent_run_id was not minted")
	}

	// A second record of the same harness session reaches the same run.
	again := stampSpawned(t, sessions, spawnedFeatures(), func() string { return spawnedInstallation }, spawnedRecord(spawnedPiChildBase, by))
	if spawnedID(t, again).AgentRunID != tr.AgentRunID {
		t.Fatal("a second record of the same harness session got another run")
	}

	// The inherited token did not move: the ks key still answers for the
	// parent session, and the child's harness key is unmapped (§11).
	if s, err := sessions.Resolve(sessionid.Request{KSToken: "ks_shared"}); err != nil || s.Source != sessionid.SourceKS {
		t.Fatalf("Resolve(ks_shared) = %+v, %v; want the ks session", s, err)
	}
	if _, ok := sessions.Lookup(sessionid.Request{HarnessKind: "pi", HarnessSessionID: "sess-pi-child"}); ok {
		t.Fatal("the spawned path mapped the child's harness key")
	}
}

// TestSpawnedSubagentKeepsHookLinkage (§8): a subagent inside a spawned
// harness keeps linkage hook, its run under its native ID in the parent
// session, its parent the child's root run — and carries
// spawned_by_agent_run_id.
func TestSpawnedSubagentKeepsHookLinkage(t *testing.T) {
	sessions := sessionid.New()
	by := spawnedByJSON(t, sessions)
	rootRaw := spawnedRecord(spawnedClaudeBase, by)
	subRaw := spawnedRecord(spawnedClaudeBase+spawnedSubagentPart, by)
	root := spawnedID(t, stampSpawned(t, sessions, spawnedFeatures(), func() string { return spawnedInstallation }, rootRaw))
	sub := spawnedID(t, stampSpawned(t, sessions, spawnedFeatures(), func() string { return spawnedInstallation }, subRaw))

	if root.Linkage != traceref.LinkageSpawned {
		t.Fatalf("root linkage = %q, want %q", root.Linkage, traceref.LinkageSpawned)
	}
	if sub.Linkage != traceref.LinkageHook {
		t.Fatalf("subagent linkage = %q, want %q", sub.Linkage, traceref.LinkageHook)
	}
	if sub.TraceSessionID != root.TraceSessionID {
		t.Fatalf("subagent session %s, want the parent session %s", sub.TraceSessionID, root.TraceSessionID)
	}
	if sub.ParentAgentRunID == nil || *sub.ParentAgentRunID != root.AgentRunID {
		t.Fatalf("subagent parent %v, want the child's root run %s", sub.ParentAgentRunID, root.AgentRunID)
	}
	if root.SpawnedByAgentRunID == nil || sub.SpawnedByAgentRunID == nil || *root.SpawnedByAgentRunID != *sub.SpawnedByAgentRunID {
		t.Fatalf("spawned_by_agent_run_id = root %v sub %v, want the same parent run on both", root.SpawnedByAgentRunID, sub.SpawnedByAgentRunID)
	}
	if sub.AgentRunID == root.AgentRunID {
		t.Fatal("the subagent shares the root run")
	}
}

// TestSpawnedStampingIsInvisibleWhenNotAccepted (§6, §11): a spawned record
// the daemon cannot accept — the feature is off, the catalog is old, the
// spawned_by set is partial or malformed, or the parent lives on another
// installation — ships byte-for-byte what the same record without
// spawned_by ships today.
func TestSpawnedStampingIsInvisibleWhenNotAccepted(t *testing.T) {
	cases := []struct {
		name      string
		features  *CatalogFeatures
		spawnedBy func(t *testing.T, sessions *sessionid.Resolver) string
		own       func() string
	}{
		// The feature gates first: the catalog must advertise
		// spawned_runs_v1, and an old catalog does not.
		{
			name:      "feature not advertised",
			features:  outcomeFeatures(FeatureTraceRefV1, FeatureSubagentFieldsV1),
			spawnedBy: spawnedByJSON,
			own:       func() string { return spawnedInstallation },
		},
		{
			name:      "old catalog",
			features:  outcomeFeatures(),
			spawnedBy: spawnedByJSON,
			own:       func() string { return spawnedInstallation },
		},
		{
			name:     "partial variable set",
			features: spawnedFeatures(),
			spawnedBy: func(t *testing.T, sessions *sessionid.Resolver) string {
				return `,"spawned_by":{"installation_id":"` + spawnedInstallation + `","trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"}`
			},
			own: func() string { return spawnedInstallation },
		},
		{
			name:     "malformed id",
			features: spawnedFeatures(),
			spawnedBy: func(t *testing.T, sessions *sessionid.Resolver) string {
				return `,"spawned_by":{"installation_id":"not-a-uuid","trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"0193f6a2-7c1e-7f00-8a00-000000000001"}`
			},
			own: func() string { return spawnedInstallation },
		},
		{
			name:      "another installation",
			features:  spawnedFeatures(),
			spawnedBy: spawnedByJSON,
			own:       func() string { return "018f1c22-3a4b-4c6d-8e9f-ffffffffffff" },
		},
		{
			name:      "own installation unknown",
			features:  spawnedFeatures(),
			spawnedBy: spawnedByJSON,
			own:       func() string { return "" },
		},
		{
			name:      "nil installation source",
			features:  spawnedFeatures(),
			spawnedBy: spawnedByJSON,
			own:       nil,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// One resolver for both records: the spawned record that is not
			// accepted follows today's path, so the plain record that follows
			// it must reach the same session and run, byte for byte.
			sessions := sessionid.New()
			by := tc.spawnedBy(t, sessions)
			out := stampSpawned(t, sessions, tc.features, tc.own, spawnedRecord(spawnedPiChildBase, by))
			want := stampSpawned(t, sessions, tc.features, tc.own, spawnedRecordPlain(spawnedPiChildBase))
			if flushedJSON(t, out) != flushedJSON(t, want) {
				t.Fatalf("spawned record shipped %s, want today's %s", flushedJSON(t, out), flushedJSON(t, want))
			}
		})
	}
}

// TestSpawnedByNeverForwards: spawned_by is a spool-only field; the flush
// mapper never sends it.
func TestSpawnedByNeverForwards(t *testing.T) {
	sessions := sessionid.New()
	rec, ok := harnessAuditRecordFrom(json.RawMessage(spawnedRecord(spawnedPiChildBase, spawnedByJSON(t, sessions))))
	if !ok {
		t.Fatal("flush mapper rejected the spawned record")
	}
	out, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(out, []byte("spawned_by")) {
		t.Fatalf("flushed record carries spawned_by: %s", out)
	}
}
