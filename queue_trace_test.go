package connectorruntime

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// queueTraceInstallation is the installation the parent harness and the serve
// daemon under test both run on: the fake catalog's identity, in the
// canonical lowercase UUID form the spawned_by wire rule requires.
const queueTraceInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e5f"

// queueTraceSessionStart creates a kei.session/v2 session on the serve
// daemon's socket and returns its id (the ks_ token the harness runs with).
func queueTraceSessionStart(t *testing.T, c *http.Client) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, "http://unix/v1/session",
		strings.NewReader(`{"schema":"kei.session/v2","source":"discord","external_id":"queue-trace-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+heartbeatTestToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out struct {
		SessionID string `json:"session_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || !strings.HasPrefix(out.SessionID, "ks_") {
		t.Fatalf("PUT /v1/session = %d, session_id %q", resp.StatusCode, out.SessionID)
	}
	return out.SessionID
}

// queueTraceSessionGet asks GET /v1/session for the trace position the SDK
// would hand to a harness it spawns, the way Agentware does.
func queueTraceSessionGet(t *testing.T, c *http.Client, token string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://unix/v1/session", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+heartbeatTestToken)
	req.Header.Set("X-Kei-Session", token)
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/session = %d", resp.StatusCode)
	}
	var out struct {
		Trace *struct {
			InstallationID string `json:"installation_id"`
			TraceSessionID string `json:"trace_session_id"`
		} `json:"trace"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.Trace == nil {
		t.Fatalf("GET /v1/session answered no trace position: %v", err)
	}
	if out.Trace.InstallationID != queueTraceInstallation {
		t.Fatalf("trace installation = %q, want %q", out.Trace.InstallationID, queueTraceInstallation)
	}
	if _, err := uuid.Parse(out.Trace.TraceSessionID); err != nil {
		t.Fatalf("trace_session_id %q: %v", out.Trace.TraceSessionID, err)
	}
	return out.Trace.TraceSessionID
}

// queueTraceFlush stops the serve daemon and waits for its final flush.
func queueTraceFlush(t *testing.T, serve *serveRun) {
	t.Helper()
	serve.cancel()
	if code := serve.exit(t); code != 0 {
		t.Fatalf("serve exit = %d", code)
	}
}

// assertSpawnedSharesParentTrace checks the shipped records of the parent's
// tool call and of the harness it spawned: one trace session, the child at a
// spawned run under the parent run it was handed.
func assertSpawnedSharesParentTrace(t *testing.T, catalog *traceCatalog, parentToolUseID, childToolUseID, getTrace, parentRun string) {
	t.Helper()
	one := func(id string) map[string]json.RawMessage {
		t.Helper()
		recs := catalog.records("tool_use_id", id)
		if len(recs) != 1 {
			t.Fatalf("record %s shipped %d times, want once", id, len(recs))
		}
		return recs[0]
	}
	parent, child := traceOf(t, one(parentToolUseID)), traceOf(t, one(childToolUseID))
	if parent.TraceSessionID != getTrace {
		t.Fatalf("the parent's flushed trace session is %s, but GET /v1/session gave the SDK %s", parent.TraceSessionID, getTrace)
	}
	if child.TraceSessionID != parent.TraceSessionID {
		t.Fatalf("the spawned harness ran in trace session %s, its parent's run in %s", child.TraceSessionID, parent.TraceSessionID)
	}
	if child.ParentAgentRunID != parentRun {
		t.Fatalf("spawned parent run = %q, want %q", child.ParentAgentRunID, parentRun)
	}
}

// queueTraceStartServe starts a serve daemon that advertises the spawned
// features and waits until its heartbeat has carried the contract features in.
func queueTraceStartServe(t *testing.T, catalog *traceCatalog, url, dir string, tune func(*Config)) *serveRun {
	t.Helper()
	cfg := supervisedServeConfig(url, dir)
	if tune != nil {
		tune(&cfg)
	}
	serve := startServe(t, cfg)
	// Serve sends schema-2 heartbeats; three mean the first response's
	// contract features are in.
	catalog.waitForBeats(t, 2, 3)
	return serve
}

// queueTraceSpawnedSetup fills the catalog and the environment a spawned
// harness flow needs: this installation's UUID and the parent's position.
func queueTraceSpawnedSetup(t *testing.T, getTrace string) uuid.UUID {
	t.Helper()
	parentRun, err := uuid.NewV7()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEI_PARENT_INSTALLATION_ID", queueTraceInstallation)
	t.Setenv("KEI_PARENT_TRACE_SESSION_ID", getTrace)
	t.Setenv("KEI_PARENT_AGENT_RUN_ID", parentRun.String())
	return parentRun
}

// TestSpawnedHarnessTraceAtQueue reproduces the spawned-harness trace split:
// a harness session's hook record is queued, an SDK agent asks GET /v1/session
// for its trace ID before the collector's first flush, spawns a harness with
// it, and the later flush stamps the harness session's records with a
// different ID. The spawned harness's root run must share its parent's trace.
func TestSpawnedHarnessTraceAtQueue(t *testing.T) {
	catalog, url := newTraceCatalog(t)
	catalog.installationID = queueTraceInstallation
	catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
	dir := t.TempDir()
	serve := queueTraceStartServe(t, catalog, url, dir, nil)

	token := queueTraceSessionStart(t, serve.client())
	t.Setenv("KEI_SESSION_ID", token)

	// Step 1: the harness session's hook record is queued (the tool call that
	// starts the SDK agent). No flush runs: the collector polls once a minute.
	claudeHook(t, dir, `{"hook_event_name":"PreToolUse","session_id":"sess-h1","tool_use_id":"tu-h1","tool_name":"Bash","tool_input":{"command":"kei-proxy run -- agent start"}}`)

	// Step 2: the SDK agent asks for its trace ID and spawns a harness.
	getTrace := queueTraceSessionGet(t, serve.client(), token)
	parentRun := queueTraceSpawnedSetup(t, getTrace)

	// Step 3: the spawned harness's hook records queue with the parent's
	// position; the collector then flushes and stamps everything (step 4: H1
	// gets its ID only at the flush, and the token moves with it).
	claudeHook(t, dir, `{"hook_event_name":"PreToolUse","session_id":"sess-child","tool_use_id":"tu-child","tool_name":"Bash","tool_input":{"command":"date -u"}}`)
	queueTraceFlush(t, serve)

	// The spawned harness's root run must share its parent's trace.
	assertSpawnedSharesParentTrace(t, catalog, "tu-h1", "tu-child", getTrace, parentRun.String())
}

// TestSpawnedHarnessTraceAfterIdleExpiry: the session idled past the
// session map's TTL, so its trace session expired — state lost while the
// daemon keeps running — and the SDK asks for its position again before the
// next flush. A full daemon restart cannot split a spawn (kei sessions live
// in memory only, so GET for an old token is 404 and no harness is spawned);
// the reachable loss is the map entry's expiry. The next record must land in
// the trace the post-expiry GET returned.
func TestSpawnedHarnessTraceAfterIdleExpiry(t *testing.T) {
	catalog, url := newTraceCatalog(t)
	catalog.installationID = queueTraceInstallation
	catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
	dir := t.TempDir()
	serve := queueTraceStartServe(t, catalog, url, dir, func(c *Config) { c.SessionMapTTL = 500 * time.Millisecond })
	token := queueTraceSessionStart(t, serve.client())
	t.Setenv("KEI_SESSION_ID", token)

	// The session idled past the TTL: the trace session the first position
	// minted is gone, the kei session itself is not.
	queueTraceSessionGet(t, serve.client(), token)
	time.Sleep(700 * time.Millisecond)

	// The SDK asks for its position, then the parent's next record is
	// queued and flushed with the spawned harness's records.
	getTrace := queueTraceSessionGet(t, serve.client(), token)
	claudeHook(t, dir, `{"hook_event_name":"PreToolUse","session_id":"sess-h1","tool_use_id":"tu-h1-2","tool_name":"Bash","tool_input":{"command":"kei-proxy run -- agent start"}}`)
	parentRun := queueTraceSpawnedSetup(t, getTrace)
	claudeHook(t, dir, `{"hook_event_name":"PreToolUse","session_id":"sess-child","tool_use_id":"tu-child-2","tool_name":"Bash","tool_input":{"command":"date -u"}}`)
	queueTraceFlush(t, serve)

	assertSpawnedSharesParentTrace(t, catalog, "tu-h1-2", "tu-child-2", getTrace, parentRun.String())
}
