package connectorruntime

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// heartbeatSpawnedInstallation is the installation the parent harness and the
// heartbeat collector under test both run on: the fake catalog's identity.
const heartbeatSpawnedInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e5f"

// TestHeartbeatCollectorStampsSpawnedIntoTheParentSession: in owner mode (the
// heartbeat service claimed the state directory), a spawned harness's hook
// records join their parent's trace session, as they do under serve. The
// parent ran on this installation, so nothing is warned and no record is
// left on the old path.
func TestHeartbeatCollectorStampsSpawnedIntoTheParentSession(t *testing.T) {
	catalog, url := newTraceCatalog(t)
	catalog.installationID = heartbeatSpawnedInstallation
	catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
	dir := t.TempDir()

	parentSession, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	parentRun, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEI_PARENT_INSTALLATION_ID", heartbeatSpawnedInstallation)
	t.Setenv("KEI_PARENT_TRACE_SESSION_ID", parentSession.String())
	t.Setenv("KEI_PARENT_AGENT_RUN_ID", parentRun.String())

	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	stop := startHeartbeatService(t, supervisedServeConfig(url, dir), "--output", "jsonl")
	// startHeartbeatService returns before its goroutine has resolved identity,
	// opened the collector, or applied the first contract-feature response.
	// Two beats ensure the first response has been handled before the hook is
	// spooled and the service is stopped.
	catalog.waitForBeats(t, 2, 2)
	claudeHook(t, dir, `{"hook_event_name":"PreToolUse","session_id":"sess-spawned","tool_use_id":"tu-spawn","tool_name":"Bash","tool_input":{"command":"date"}}`)
	stop()

	recs := catalog.records("tool_use_id", "tu-spawn")
	if len(recs) != 1 {
		t.Fatalf("spawned record shipped %d times, want once", len(recs))
	}
	raw, ok := recs[0]["trace"]
	if !ok {
		t.Fatalf("record shipped without trace: %v", recs[0])
	}
	var tr struct {
		TraceSessionID      string `json:"trace_session_id"`
		ParentAgentRunID    string `json:"parent_agent_run_id"`
		Linkage             string `json:"linkage"`
		SpawnedByAgentRunID string `json:"spawned_by_agent_run_id"`
	}
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	if tr.TraceSessionID != parentSession.String() {
		t.Errorf("trace_session_id = %s, want the parent session %s", tr.TraceSessionID, parentSession)
	}
	if tr.Linkage != string(traceref.LinkageSpawned) {
		t.Errorf("linkage = %q, want %q", tr.Linkage, traceref.LinkageSpawned)
	}
	if tr.ParentAgentRunID != parentRun.String() || tr.SpawnedByAgentRunID != parentRun.String() {
		t.Errorf("parent_agent_run_id = %q, spawned_by_agent_run_id = %q, want the parent run %s",
			tr.ParentAgentRunID, tr.SpawnedByAgentRunID, parentRun)
	}
	const warn = "trace stamping ignored a spawned harness's parent"
	if strings.Contains(logs.String(), warn) {
		t.Errorf("the collector warned about a parent it could have joined:\n%s", &logs)
	}
}
