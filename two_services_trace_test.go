package connectorruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/hooks"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// traceCatalog is a fake catalog that advertises contract features as the
// real one does: always on whoami, and on a heartbeat only when the request
// accepts JSON (204 otherwise).
type traceCatalog struct {
	mu sync.Mutex
	// rolledBack makes it answer heartbeats as a catalog without contract
	// features: 204, whatever the request accepts.
	rolledBack bool
	// beats counts heartbeats by schema_version: serve and the jsonl
	// heartbeat send 2, the text heartbeat sends none (0).
	beats map[int]int
	audit []map[string]json.RawMessage
	// installationID and contractFeatures are what whoami and a heartbeat
	// advertise; newTraceCatalog fills them with today's defaults.
	installationID   string
	contractFeatures []string
}

func newTraceCatalog(t *testing.T) (*traceCatalog, string) {
	t.Helper()
	c := &traceCatalog{beats: map[int]int{}, installationID: "installation-1",
		contractFeatures: []string{keiruntime.FeatureTraceRefV1, keiruntime.FeatureSubagentFieldsV1, keiruntime.FeatureOutcomeV1}}
	srv := httptest.NewServer(c)
	t.Cleanup(srv.Close)
	return c, srv.URL
}

func (c *traceCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	features := c.contractFeatures
	installation := c.installationID
	switch r.URL.Path {
	case "/api/v1/runtime/whoami":
		_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: installation, OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
			Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: features})
	case "/api/v1/runtime:heartbeat":
		var body struct {
			SchemaVersion int `json:"schema_version"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.beats[body.SchemaVersion]++
		if c.rolledBack || !strings.Contains(r.Header.Get("Accept"), "application/json") {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(keiruntime.HeartbeatResponse{ContractFeatures: features})
	case "/api/v1/runtime/audit:flush":
		var body struct {
			Records []map[string]json.RawMessage `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		c.audit = append(c.audit, body.Records...)
		n := len(body.Records)
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": n, "received": n, "skipped": 0})
	case "/api/v1/runtime/harness-tool-events:batchCreate":
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": 1})
	default:
		http.NotFound(w, r)
	}
}

// waitForBeats waits for n more heartbeats of a schema version. Two more mean
// the sender has handled the response to the first.
func (c *traceCatalog) waitForBeats(t *testing.T, schemaVersion, n int) {
	t.Helper()
	count := func() int {
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.beats[schemaVersion]
	}
	want := count() + n
	eventually(t, "heartbeats", func() bool { return count() >= want })
}

func (c *traceCatalog) setRolledBack() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rolledBack = true
}

// records returns the shipped audit records whose key has value.
func (c *traceCatalog) records(key, value string) []map[string]json.RawMessage {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]json.RawMessage
	for _, rec := range c.audit {
		if string(rec[key]) == `"`+value+`"` {
			out = append(out, rec)
		}
	}
	return out
}

type shippedTrace struct {
	TraceSessionID   string `json:"trace_session_id"`
	AgentRunID       string `json:"agent_run_id"`
	ParentAgentRunID string `json:"parent_agent_run_id"`
	NativeAgentID    string `json:"native_agent_id"`
}

func traceOf(t *testing.T, rec map[string]json.RawMessage) shippedTrace {
	t.Helper()
	raw, ok := rec["trace"]
	if !ok {
		t.Fatalf("record shipped without trace: tool_use_id=%s span_id=%s", rec["tool_use_id"], rec["span_id"])
	}
	var tr shippedTrace
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatal(err)
	}
	return tr
}

// claudeHook runs the rendered `kei-proxy hook claude` against a state
// directory, as Claude Code does.
func claudeHook(t *testing.T, stateDir, event string) {
	t.Helper()
	cfg := hooks.Config{RuntimeStateDir: stateDir, AppendAudit: hooks.SpoolAppender("", stateDir, 0)}
	if code := hooks.Run([]string{"claude"}, strings.NewReader(event), io.Discard, io.Discard, cfg); code != 0 {
		t.Fatalf("hook exit = %d", code)
	}
}

const (
	claudeRootPre = `{"hook_event_name":"PreToolUse","session_id":"sess-1","tool_use_id":"tu-root","tool_name":"Bash","tool_input":{"command":"date -u"}}`
	claudeSubPre  = `{"hook_event_name":"PreToolUse","session_id":"sess-1","tool_use_id":"tu-sub","tool_name":"Bash","tool_input":{"command":"ls"},"agent_id":"agent-sub","agent_type":"general-purpose"}`
	// ksDecision is a serve decision record of a daemon session.
	ksDecision = `{"span_id":"span-1","invoked_at":"2026-12-18T18:20:00Z","invoking_subject":"user:u-1","delegation_depth":0,"agent_id":"agent-7","framework":"agentware","tool_name":"web_search","resources_touched":[],"decision":"allow","bundle_state":"fresh","session_id":"ks_sdk"}`
)

// startHeartbeatService runs `kei-proxy runtime heartbeat`, the heartbeat service,
// and returns a func that stops it and waits for its final flush.
func startHeartbeatService(t *testing.T, cfg Config, args ...string) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var stderr bytes.Buffer
	go func() {
		done <- runRuntimeHeartbeat(ctx, append([]string{"--interval", "1s"}, args...), strings.NewReader(""), io.Discard, &stderr, cfg, func(string) string { return "" }, NewRuntimeClient)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case code := <-done:
				if code != 0 {
					t.Errorf("heartbeat exit = %d: %s", code, stderr.String())
				}
			case <-time.After(10 * time.Second):
				t.Error("heartbeat did not stop")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// TestTwoServicesStampTheirOwnSpools reproduces the two-service install
// (E2E E1, 2026-12-18): the heartbeat service owns state directory A, where
// Claude Code hooks spool, and the serve daemon owns B. Each ships its own
// spool, once, stamped from its own session map.
func TestTwoServicesStampTheirOwnSpools(t *testing.T) {
	catalog, url := newTraceCatalog(t)
	dirA, dirB := t.TempDir(), t.TempDir()
	stopHeartbeat := startHeartbeatService(t, supervisedServeConfig(url, dirA))
	serve := startServe(t, supervisedServeConfig(url, dirB))
	// Records spooled after each service has handled a heartbeat response,
	// so a response that clears the features is caught.
	catalog.waitForBeats(t, 0, 3)
	catalog.waitForBeats(t, 2, 2)

	claudeHook(t, dirA, claudeRootPre)
	claudeHook(t, dirA, claudeSubPre)
	if err := keiruntime.NewAuditSpool(keiruntime.HarnessAuditPath(dirB), 0).Append(keiruntime.EventClassDecision, []byte(ksDecision)); err != nil {
		t.Fatal(err)
	}
	stopHeartbeat()
	serve.cancel()
	if code := serve.exit(t); code != 0 {
		t.Fatalf("serve exit = %d", code)
	}

	one := func(key, value string) map[string]json.RawMessage {
		t.Helper()
		recs := catalog.records(key, value)
		if len(recs) != 1 {
			t.Fatalf("%s %s shipped %d times, want once", key, value, len(recs))
		}
		return recs[0]
	}
	t.Run("serve decision", func(t *testing.T) {
		traceOf(t, one("span_id", "span-1"))
	})
	t.Run("claude hook records", func(t *testing.T) {
		root, sub := traceOf(t, one("tool_use_id", "tu-root")), traceOf(t, one("tool_use_id", "tu-sub"))
		if root.TraceSessionID != sub.TraceSessionID {
			t.Fatalf("one Claude session got two trace sessions: %s, %s", root.TraceSessionID, sub.TraceSessionID)
		}
		if sub.ParentAgentRunID != root.AgentRunID || sub.NativeAgentID != "agent-sub" {
			t.Fatalf("subagent trace = %+v, want a child of run %s", sub, root.AgentRunID)
		}
	})
	t.Run("one session map per state directory", func(t *testing.T) {
		for dir, want := range map[string]struct{ has, lacks string }{
			dirA: {has: "sess-1", lacks: `"ks:`},
			dirB: {has: `"ks:`, lacks: "sess-1"},
		} {
			raw, err := os.ReadFile(filepath.Join(dir, sessionid.FileName))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(raw, []byte(want.has)) || bytes.Contains(raw, []byte(want.lacks)) {
				t.Fatalf("session map has %q / lacks %q does not hold: %s", want.has, want.lacks, raw)
			}
		}
	})
}

// TestHeartbeatServiceStampsWithoutServe: a standard `kei connect` install
// runs only the heartbeat service, in either output mode. The trace session
// survives its restart.
func TestHeartbeatServiceStampsWithoutServe(t *testing.T) {
	for _, output := range []string{"text", "jsonl"} {
		t.Run(output, func(t *testing.T) {
			catalog, url := newTraceCatalog(t)
			dir := t.TempDir()
			claudeHook(t, dir, claudeRootPre)
			for _, id := range []string{"tu-root", "tu-sub"} {
				stop := startHeartbeatService(t, supervisedServeConfig(url, dir), "--output", output)
				eventually(t, "the first flush", func() bool { return len(catalog.records("tool_use_id", id)) == 1 })
				stop()
				if id == "tu-root" {
					claudeHook(t, dir, claudeSubPre)
				}
			}
			root, sub := traceOf(t, catalog.records("tool_use_id", "tu-root")[0]), traceOf(t, catalog.records("tool_use_id", "tu-sub")[0])
			if root.TraceSessionID != sub.TraceSessionID || sub.ParentAgentRunID != root.AgentRunID {
				t.Fatalf("a restart split the session: %+v then %+v", root, sub)
			}
		})
	}
}

// TestHeartbeatServiceStopsStampingForARolledBackCatalog: a 204 means the
// catalog has no contract features, whatever whoami said earlier; its strict
// flush handlers would reject the new fields.
func TestHeartbeatServiceStopsStampingForARolledBackCatalog(t *testing.T) {
	catalog, url := newTraceCatalog(t)
	dir := t.TempDir()
	stop := startHeartbeatService(t, supervisedServeConfig(url, dir))
	catalog.setRolledBack()
	catalog.waitForBeats(t, 0, 3)
	claudeHook(t, dir, claudeRootPre)
	stop()
	recs := catalog.records("tool_use_id", "tu-root")
	if len(recs) != 1 {
		t.Fatalf("record shipped %d times, want once", len(recs))
	}
	if _, ok := recs[0]["trace"]; ok {
		t.Fatal("trace sent to a catalog that stopped advertising it")
	}
}
