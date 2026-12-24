package runtime_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// Wire fixtures for the spawned_by object (eng spec spawned-harness-subagent
// §3): the launching SDK's installation, trace session and run. The session
// and run follow the §1 wire rule for UUIDv7; the installation is a
// canonical lowercase UUID in its own format.
const (
	spawnedByInstallation = "236a6d47-7f61-4a26-9f10-4e1f7a0928d1"
	spawnedBySession      = sdkRootRun
	spawnedByRun          = sdkChildRun
	spawnedByCaller       = `{"harness":"pi","origin":"automation","session_ref":"session:9c1f3a0d2b"}`

	spawnedByObj = `{"installation_id":"` + spawnedByInstallation +
		`","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`
	spawnedByJSON = `"spawned_by":` + spawnedByObj
)

// authorizeSpawned posts an authorize request in a fresh named session and
// returns the response code, the body and every audit event emitted.
func authorizeSpawned(t *testing.T, caller, spawnedBy, extra string) (int, string, []map[string]any) {
	t.Helper()
	body := `{"schema":"kei.authorize-request/v1","tool":"web_search"`
	if caller != "" {
		body += `,"caller":` + caller
	}
	if spawnedBy != "" {
		body += `,"spawned_by":` + spawnedBy
	}
	body += extra + `}`
	return authorizeWithBody(t, body)
}

// TestSpawnedByJoinsParentSession: a socket request carrying a valid
// spawned_by is accepted, the decision is unchanged, and the event spools the
// parent so the collector stamps the record into the parent's trace session,
// at the run the catalog keys spawned:<parent run>:<harness>:<session ref>.
// A partial or malformed set never changes today's output (§7, §11).
func TestSpawnedByJoinsParentSession(t *testing.T) {
	t.Run("accepted and recorded", func(t *testing.T) {
		code, out, events := authorizeSpawned(t, spawnedByCaller, spawnedByObj, "")
		if code != http.StatusOK || len(events) != 1 {
			t.Fatalf("status = %d events = %d body = %s", code, len(events), out)
		}
		by, ok := events[0]["spawned_by"].(map[string]any)
		if !ok {
			t.Fatalf("event carries no spawned_by object: %v", events[0])
		}
		if by["installation_id"] != spawnedByInstallation || by["trace_session_id"] != spawnedBySession || by["agent_run_id"] != spawnedByRun {
			t.Errorf("spawned_by = %v", by)
		}
	})

	t.Run("the flushed record joins the parent's trace session", func(t *testing.T) {
		line := `{"span_id":"s1","invoked_at":"2026-01-02T03:04:05Z","invoking_subject":"user:u",` +
			`"tool_name":"web_search","decision":"allow","caller_harness":"pi","caller_session_ref":"session:9c1f3a0d2b",` +
			spawnedByJSON + `}`
		sessions := sessionid.New()
		records, bodies := flushSpawned(t, []json.RawMessage{json.RawMessage(line)}, sessions, "trace_ref_v1", "spawned_runs_v1")
		if len(records) != 1 {
			t.Fatalf("catalog got %d records, want 1", len(records))
		}
		tr := records[0].Trace
		if tr == nil {
			t.Fatalf("flushed record has no trace: %s", bodies)
		}
		if tr.TraceSessionID.String() != spawnedBySession {
			t.Errorf("trace_session_id = %s, want the parent's %s", tr.TraceSessionID, spawnedBySession)
		}
		if tr.Linkage != traceref.LinkageSpawned {
			t.Errorf("linkage = %s, want spawned", tr.Linkage)
		}
		if tr.ParentAgentRunID == nil || tr.ParentAgentRunID.String() != spawnedByRun {
			t.Errorf("parent_agent_run_id = %v, want %s", tr.ParentAgentRunID, spawnedByRun)
		}
		if tr.SpawnedByAgentRunID == nil || tr.SpawnedByAgentRunID.String() != spawnedByRun {
			t.Errorf("spawned_by_agent_run_id = %v, want %s", tr.SpawnedByAgentRunID, spawnedByRun)
		}
		// The record's run is the child's root run, keyed the way the catalog
		// keys it, in the parent's run map.
		key := "spawned:" + spawnedByRun + ":pi:session:9c1f3a0d2b"
		child, err := sessions.SpawnedRunID(mustUUID(t, spawnedBySession), key)
		if err != nil || child.String() != tr.AgentRunID.String() {
			t.Errorf("record run = %s, want the parent session's spawned run (%v)", tr.AgentRunID, err)
		}
	})

	t.Run("a partial set stamps as today", func(t *testing.T) {
		line := `{"span_id":"s1","invoked_at":"2026-01-02T03:04:05Z","invoking_subject":"user:u",` +
			`"tool_name":"web_search","decision":"allow","caller_harness":"pi","caller_session_ref":"session:9c1f3a0d2b",` +
			`"spawned_by":{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `"}}`
		records, bodies := flushSpawned(t, []json.RawMessage{json.RawMessage(line)}, sessionid.New(), "trace_ref_v1", "spawned_runs_v1")
		if len(records) != 1 {
			t.Fatalf("catalog got %d records, want 1", len(records))
		}
		if records[0].Trace != nil {
			t.Errorf("a partial set changed the stamp: %+v", records[0].Trace)
		}
		if strings.Contains(bodies, `"spawned_by":`) || strings.Contains(bodies, spawnedBySession) {
			t.Errorf("flush body carries spawned remnants: %s", bodies)
		}
	})
}

// TestSocketAuthorizeRejectsMalformedSpawnedBy: a spawned_by that is partial
// or contradicts the request is a 400 naming the field, with no decision
// recorded and no echo of the value. The harness retries without it (§3).
func TestSocketAuthorizeRejectsMalformedSpawnedBy(t *testing.T) {
	const marker = "fake-secret-marker"
	for name, tc := range map[string]struct{ spawnedBy, caller, extra, field string }{
		"partial set":                {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `"}`, spawnedByCaller, "", "agent_run_id"},
		"empty":                      {`{}`, spawnedByCaller, "", "agent_run_id"},
		"installation":               {`{"installation_id":"` + marker + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`, spawnedByCaller, "", "installation_id"},
		"uppercase installation":     {`{"installation_id":"` + strings.ToUpper(spawnedByInstallation) + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`, spawnedByCaller, "", "installation_id"},
		"trace session":              {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + marker + `","agent_run_id":"` + spawnedByRun + `"}`, spawnedByCaller, "", "trace_session_id"},
		"run not a UUIDv7":           {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"7b0c2a52-6d4e-4c1b-9a53-0e1b2c3d4e5f"}`, spawnedByCaller, "", "agent_run_id"},
		"combined with trace":        {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`, spawnedByCaller, `,"trace":{"agent_run_id":"` + sdkRootRun + `","linkage":"none"}`, "trace"},
		"no caller":                  {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`, "", "", "caller"},
		"caller without session_ref": {`{"installation_id":"` + spawnedByInstallation + `","trace_session_id":"` + spawnedBySession + `","agent_run_id":"` + spawnedByRun + `"}`, `{"harness":"pi","origin":"automation"}`, "", "caller"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, events := authorizeSpawned(t, tc.caller, tc.spawnedBy, tc.extra)
			if code != http.StatusBadRequest || !strings.Contains(out, "invalid_request") || !strings.Contains(out, tc.field) {
				t.Fatalf("status = %d body = %s, want 400 invalid_request naming %s", code, out, tc.field)
			}
			if len(events) != 0 || strings.Contains(out, marker) {
				t.Errorf("events = %d, body = %s; want none recorded and no echo", len(events), out)
			}
		})
	}
	t.Run("absent or null is accepted and spools nothing", func(t *testing.T) {
		for _, by := range []string{"", "null"} {
			code, out, events := authorizeSpawned(t, spawnedByCaller, by, "")
			if code != http.StatusOK || len(events) != 1 {
				t.Fatalf("status = %d events = %d body = %s", code, len(events), out)
			}
			if _, ok := events[0]["spawned_by"]; ok {
				t.Errorf("a request without spawned_by spooled it: %v", events[0]["spawned_by"])
			}
		}
	})
}

// mustUUID parses a fixture.
func mustUUID(t *testing.T, s string) uuid.UUID {
	id, err := traceref.ParseID(s)
	if err != nil {
		t.Fatalf("fixture %s: %v", s, err)
	}
	return id
}

// flushSpawned ships spool lines through a stamping collector that knows this
// installation, and returns the flushed decision records and bodies.
func flushSpawned(t *testing.T, lines []json.RawMessage, sessions *sessionid.Resolver, features ...string) ([]flushedDecision, string) {
	t.Helper()
	var mu sync.Mutex
	var records []flushedDecision
	var bodies strings.Builder
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var env struct {
			Records []flushedDecision `json:"records"`
		}
		_ = json.Unmarshal(body, &env)
		mu.Lock()
		records = append(records, env.Records...)
		bodies.Write(body)
		mu.Unlock()
		n := len(env.Records)
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": n, "received": n, "skipped": 0})
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "audit", "decisions.jsonl")
	spool := keiruntime.NewPrivateAuditSpool(path, 0)
	for _, line := range lines {
		if err := spool.Append(keiruntime.EventClassDecision, line); err != nil {
			t.Fatal(err)
		}
	}
	cfg := connectorruntime.Config{RuntimeToken: policyTestToken, RuntimeControlPlaneURL: server.URL}
	c := keiruntime.NewCollector(path, keiruntime.NewABACFlushClientFromConfig(cfg, 5*time.Second), 100)
	var advertised keiruntime.CatalogFeatures
	advertised.Set(features)
	c.EnableTraceStamping(keiruntime.NewTraceStamper(sessions, &advertised, keiruntime.WithInstallationSource(func() string { return spawnedByInstallation })))
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatalf("collector run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return records, bodies.String()
}

// TestSessionAdvertisesSpawnedByV1 covers the eng-spec SP4 row: the session
// response tells spawned-socket harnesses that spawned_by is accepted, next
// to trace_v1.
func TestSessionAdvertisesSpawnedByV1(t *testing.T) {
	l, h := multiSessionPDP(t, &perSubjectI11{}, nil)
	id := createSession(t, h, "ext-alice")

	get := sessionRequest(h, http.MethodGet, "/v1/session", id, "")
	if get.Code != http.StatusOK {
		t.Fatalf("GET /v1/session = %d %s", get.Code, get.Body.String())
	}
	var resp struct {
		Features []string `json:"features"`
	}
	if err := json.Unmarshal(get.Body.Bytes(), &resp); err != nil {
		t.Fatalf("GET /v1/session body: %v", err)
	}
	sawTrace, sawSpawnedBy := false, false
	for _, f := range resp.Features {
		switch f {
		case "trace_v1":
			sawTrace = true
		case "spawned_by_v1":
			sawSpawnedBy = true
		}
	}
	if !sawTrace || !sawSpawnedBy {
		t.Errorf("features = %v, want trace_v1 and spawned_by_v1", resp.Features)
	}
	_ = l // the rig stays alive for the handler
}
