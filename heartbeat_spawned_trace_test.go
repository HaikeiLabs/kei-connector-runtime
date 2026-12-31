package connectorruntime

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// heartbeatSpawnedInstallation is the installation the parent harness and the
// heartbeat collector under test both run on: the fake catalog's identity.
const heartbeatSpawnedInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e5f"

const spawnedPre = `{"hook_event_name":"PreToolUse","session_id":"sess-spawned","tool_use_id":"tu-spawn","tool_name":"Bash","tool_input":{"command":"date"}}`

// spawnedHarness sets the environment that a parent on this installation gives
// the harness it starts.
func spawnedHarness(t *testing.T) (parentSession, parentRun uuid.UUID) {
	t.Helper()
	parentSession, parentRun = uuid.Must(uuid.NewV7()), uuid.Must(uuid.NewV7())
	t.Setenv("KEI_PARENT_INSTALLATION_ID", heartbeatSpawnedInstallation)
	t.Setenv("KEI_PARENT_TRACE_SESSION_ID", parentSession.String())
	t.Setenv("KEI_PARENT_AGENT_RUN_ID", parentRun.String())
	return parentSession, parentRun
}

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

	parentSession, parentRun := spawnedHarness(t)

	var logs syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	stop := startHeartbeatService(t, supervisedServeConfig(url, dir), "--output", "jsonl")
	// Before this the service may still be asking for its identity, and a stop
	// then leaves the record for the next start.
	eventually(t, "the first flush", func() bool { return strings.Contains(logs.String(), "audit collector ready") })
	claudeHook(t, dir, spawnedPre)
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

// TestHeartbeatStoppedBeforeItsIdentityKeepsTheRecord: a stop that comes before
// the service knows its identity sends nothing. The record stays in the queue,
// and the next start sends it, joined to its parent.
func TestHeartbeatStoppedBeforeItsIdentityKeepsTheRecord(t *testing.T) {
	for _, output := range []string{"text", "jsonl"} {
		t.Run(output, func(t *testing.T) {
			catalog, _ := newTraceCatalog(t)
			catalog.installationID = heartbeatSpawnedInstallation
			catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
			var answer atomic.Bool
			asked := make(chan struct{}, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/runtime/whoami" && !answer.Load() {
					select {
					case asked <- struct{}{}:
					default:
					}
					<-r.Context().Done()
					return
				}
				catalog.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)
			dir := t.TempDir()
			parentSession, _ := spawnedHarness(t)

			stop := startHeartbeatService(t, supervisedServeConfig(srv.URL, dir), "--output", output)
			<-asked
			claudeHook(t, dir, spawnedPre)
			stop()
			if n := len(catalog.records("tool_use_id", "tu-spawn")); n != 0 {
				t.Fatalf("record shipped %d times before the identity was known", n)
			}

			answer.Store(true)
			stop = startHeartbeatService(t, supervisedServeConfig(srv.URL, dir), "--output", output)
			eventually(t, "the record after the restart", func() bool { return len(catalog.records("tool_use_id", "tu-spawn")) > 0 })
			stop()
			recs := catalog.records("tool_use_id", "tu-spawn")
			if tr := traceOf(t, recs[0]); tr.TraceSessionID != parentSession.String() {
				t.Errorf("trace_session_id = %s, want the parent session %s", tr.TraceSessionID, parentSession)
			}
			// A stop right after the delivery can send it again: delivery is at
			// least once, and the span ID stays the same.
			for _, rec := range recs {
				if string(rec["span_id"]) != string(recs[0]["span_id"]) {
					t.Errorf("one record shipped with span IDs %s and %s", recs[0]["span_id"], rec["span_id"])
				}
			}
		})
	}
}
