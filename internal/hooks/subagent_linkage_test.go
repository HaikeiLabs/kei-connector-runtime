package hooks

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/google/uuid"
)

// The fixtures in testdata/claude_subagent are hook payloads captured from
// Claude Code 2.1.352 (`claude -p`, one Explore subagent that reads a file,
// then the main agent reads it too), in the order the hooks fired. Only the
// home and project paths were rewritten. Inside a subagent, every hook input
// carries agent_id and agent_type, and so do SubagentStart and SubagentStop;
// main-agent events carry neither.
const (
	fixtureSessionID = "9575cfff-9120-4fd0-930c-7cc6211a0dc8"
	fixtureAgentID   = "a06a746ca1838f1b0"
	fixtureAgentType = "Explore"
	// Tool calls the subagent made, and tool calls the main agent made.
	fixtureSubagentRead = "toolu_015Po7EYmB4stCcmRVpPvgwk"
	fixtureRootRead     = "toolu_01KmHsG3J2PRwAY5XSw3SRwE"
	fixtureRootAgent    = "toolu_01C473CogQYfB9RDHSAT11uE"
)

func claudeSubagentFixtures(t testing.TB) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", "claude_subagent", "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no claude_subagent fixtures: %v", err)
	}
	sort.Strings(paths)
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, string(data))
	}
	return out
}

// runClaudeFixtures sends every fixture through the claude hook, as Claude
// Code would, and returns the spool lines.
func runClaudeFixtures(t *testing.T, stateDir string, appendAudit func([]byte) error) {
	t.Helper()
	cfg := Config{RuntimeStateDir: stateDir, AppendAudit: appendAudit}
	for _, payload := range claudeSubagentFixtures(t) {
		var stdout bytes.Buffer
		if code := ReportPermissions([]string{"claude", "--harness", "agent-7", "--session", "ks_cc"}, strings.NewReader(payload), &stdout, cfg); code != 0 {
			t.Fatalf("hook exit %d for %s", code, payload)
		}
	}
}

type spooledSubagent struct {
	ToolUseID string `json:"tool_use_id"`
	Phase     string `json:"phase"`
	AgentID   string `json:"agent_id"`
	AgentType string `json:"agent_type"`
}

// TestClaudeHookSpoolsSubagentFields: a hook record from inside a subagent
// names the subagent (agent_id, agent_type) so the daemon can build the child
// run; a main-agent record names none. SubagentStart and SubagentStop carry no
// tool, so they spool nothing, like the other lifecycle events.
func TestClaudeHookSpoolsSubagentFields(t *testing.T) {
	var lines [][]byte
	runClaudeFixtures(t, t.TempDir(), func(record []byte) error {
		lines = append(lines, append([]byte(nil), record...))
		return nil
	})
	seen := map[string]bool{}
	for _, line := range lines {
		var rec spooledSubagent
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("spool line %s: %v", line, err)
		}
		seen[rec.ToolUseID] = true
		switch rec.ToolUseID {
		case fixtureSubagentRead:
			if rec.AgentID != fixtureAgentID || rec.AgentType != fixtureAgentType {
				t.Errorf("subagent %s record: agent_id %q agent_type %q, want %q %q", rec.Phase, rec.AgentID, rec.AgentType, fixtureAgentID, fixtureAgentType)
			}
		case fixtureRootRead, fixtureRootAgent:
			if rec.AgentID != "" || rec.AgentType != "" {
				t.Errorf("main-agent %s record names a subagent: %s", rec.Phase, line)
			}
		default:
			t.Errorf("unexpected spool record: %s", line)
		}
	}
	for _, id := range []string{fixtureSubagentRead, fixtureRootRead, fixtureRootAgent} {
		if !seen[id] {
			t.Errorf("no spool record for tool call %s", id)
		}
	}
}

// A subagent call left open when the session stops is closed by the Stop
// event, which comes from the main agent. The closing record still names the
// subagent that made the call.
func TestClaudeClosedSubagentCallKeepsItsAgent(t *testing.T) {
	fixtures := claudeSubagentFixtures(t)
	var pre string
	for _, f := range fixtures {
		if strings.Contains(f, `"PreToolUse"`) && strings.Contains(f, fixtureSubagentRead) {
			pre = f
		}
	}
	stop := `{"session_id":"` + fixtureSessionID + `","hook_event_name":"Stop","stop_hook_active":false}`
	var lines [][]byte
	cfg := Config{RuntimeStateDir: t.TempDir(), AppendAudit: func(record []byte) error {
		lines = append(lines, append([]byte(nil), record...))
		return nil
	}}
	for _, payload := range []string{pre, stop} {
		ReportPermissions([]string{"claude", "--harness", "agent-7"}, strings.NewReader(payload), io.Discard, cfg)
	}
	var closed *spooledSubagent
	for _, line := range lines {
		var rec spooledSubagent
		_ = json.Unmarshal(line, &rec)
		if rec.Phase == "decision" {
			closed = &rec
		}
	}
	if closed == nil {
		t.Fatalf("Stop did not close the subagent call: %q", lines)
	}
	if closed.AgentID != fixtureAgentID || closed.AgentType != fixtureAgentType {
		t.Fatalf("closing record agent_id %q agent_type %q, want %q %q", closed.AgentID, closed.AgentType, fixtureAgentID, fixtureAgentType)
	}
}

type collectorConfig struct{ url string }

func (c collectorConfig) IsRuntime() bool         { return true }
func (c collectorConfig) Token() string           { return "tok" }
func (c collectorConfig) ControlPlaneURL() string { return c.url }

// linkageCatalog is a fake catalog with strict flush handlers: it answers 400
// to trace without trace_ref_v1, and to native_agent_id or agent_type without
// subagent_fields_v1, as the real handlers' DisallowUnknownFields would.
type linkageCatalog struct {
	features map[string]bool

	mu      sync.Mutex
	bodies  [][]byte
	records []map[string]json.RawMessage
	bad     []string
}

func (c *linkageCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.bodies = append(c.bodies, body)
	if r.URL.Path != "/api/v1/runtime/audit:flush" {
		_ = json.NewEncoder(w).Encode(map[string]int{"received": 0})
		return
	}
	var env struct {
		Records []map[string]json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	for _, rec := range env.Records {
		for _, top := range []string{"agent_id", "agent_type", "native_agent_id"} {
			if _, ok := rec[top]; ok {
				c.bad = append(c.bad, "top-level "+top)
			}
		}
		raw, ok := rec["trace"]
		if !ok {
			continue
		}
		if !c.features[keiruntime.FeatureTraceRefV1] {
			c.bad = append(c.bad, "trace without trace_ref_v1")
		}
		var tr map[string]json.RawMessage
		_ = json.Unmarshal(raw, &tr)
		for _, f := range []string{"native_agent_id", "agent_type"} {
			if _, ok := tr[f]; ok && !c.features[keiruntime.FeatureSubagentFieldsV1] {
				c.bad = append(c.bad, f+" without subagent_fields_v1")
			}
		}
	}
	if len(c.bad) > 0 {
		http.Error(w, `{"error":{"status":"INVALID_ARGUMENT"}}`, http.StatusBadRequest)
		return
	}
	c.records = append(c.records, env.Records...)
	_ = json.NewEncoder(w).Encode(map[string]int{"upserted": len(env.Records)})
}

// shipClaudeFixtures runs the fixtures through the hook into the private
// spool, then ships the spool with a trace-stamping collector, as the serve
// daemon does, to a catalog that advertises features.
func shipClaudeFixtures(t *testing.T, features []string) *linkageCatalog {
	t.Helper()
	catalog := &linkageCatalog{features: map[string]bool{}}
	for _, f := range features {
		catalog.features[f] = true
	}
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)

	stateDir := t.TempDir()
	runClaudeFixtures(t, stateDir, SpoolAppender("", stateDir, 0))

	cfg := collectorConfig{url: server.URL}
	c := keiruntime.NewCollector(keiruntime.HarnessAuditPath(stateDir), keiruntime.NewABACFlushClientFromConfig(cfg, time.Second), 100)
	c.HarnessToolClient = keiruntime.NewHarnessToolFlushClientFromConfig(cfg, time.Second)
	c.HarnessAuditClient = keiruntime.NewHarnessAuditFlushClientFromConfig(cfg, time.Second)
	var advertised keiruntime.CatalogFeatures
	advertised.Set(features)
	c.EnableTraceStamping(keiruntime.NewTraceStamper(sessionid.New(), &advertised))
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatalf("collector run: %v", err)
	}
	if len(catalog.bad) > 0 {
		t.Fatalf("catalog rejected the flush: %v", catalog.bad)
	}
	if len(catalog.records) == 0 {
		t.Fatal("catalog stored no records")
	}
	return catalog
}

type wireTrace struct {
	TraceSessionID   string  `json:"trace_session_id"`
	AgentRunID       string  `json:"agent_run_id"`
	ParentAgentRunID *string `json:"parent_agent_run_id"`
	Linkage          string  `json:"linkage"`
	NativeAgentID    *string `json:"native_agent_id"`
	AgentType        *string `json:"agent_type"`
}

func recordTraces(t *testing.T, catalog *linkageCatalog, toolUseID string) []wireTrace {
	t.Helper()
	var out []wireTrace
	for _, rec := range catalog.records {
		if string(rec["tool_use_id"]) != `"`+toolUseID+`"` {
			continue
		}
		var tr wireTrace
		if err := json.Unmarshal(rec["trace"], &tr); err != nil {
			t.Fatalf("record %s has no trace: %v", toolUseID, err)
		}
		for _, id := range []string{tr.TraceSessionID, tr.AgentRunID} {
			if u, err := uuid.Parse(id); err != nil || u.Version() != 7 || u.String() != id {
				t.Fatalf("trace id %q breaks the wire rule", id)
			}
		}
		out = append(out, tr)
	}
	if len(out) == 0 {
		t.Fatalf("no records for tool call %s", toolUseID)
	}
	return out
}

// TestClaudeSubagentLinkage: the captured Claude Code session produces one
// trace session with a root run and one child run. The child's parent is the
// root run and its linkage is hook. native_agent_id and agent_type are sent
// only to a catalog that advertises subagent_fields_v1, and nothing new is
// sent to an older catalog.
func TestClaudeSubagentLinkage(t *testing.T) {
	t.Run("subagent_fields_v1 catalog", func(t *testing.T) {
		catalog := shipClaudeFixtures(t, []string{keiruntime.FeatureTraceRefV1, keiruntime.FeatureSubagentFieldsV1})
		root := recordTraces(t, catalog, fixtureRootRead)
		root = append(root, recordTraces(t, catalog, fixtureRootAgent)...)
		child := recordTraces(t, catalog, fixtureSubagentRead)
		rootRun := root[0].AgentRunID
		for _, tr := range root {
			if tr.AgentRunID != rootRun || tr.Linkage != "none" || tr.ParentAgentRunID != nil || tr.NativeAgentID != nil || tr.AgentType != nil {
				t.Errorf("root record trace = %+v, want root run %s, linkage none, no parent or native fields", tr, rootRun)
			}
		}
		for _, tr := range child {
			if tr.TraceSessionID != root[0].TraceSessionID {
				t.Errorf("child run in session %s, root in %s", tr.TraceSessionID, root[0].TraceSessionID)
			}
			if tr.AgentRunID == rootRun || tr.AgentRunID != child[0].AgentRunID {
				t.Errorf("child agent_run_id %s: want one run distinct from root %s", tr.AgentRunID, rootRun)
			}
			if tr.ParentAgentRunID == nil || *tr.ParentAgentRunID != rootRun || tr.Linkage != "hook" {
				t.Errorf("child trace = %+v, want parent %s, linkage hook", tr, rootRun)
			}
			if tr.NativeAgentID == nil || *tr.NativeAgentID != fixtureAgentID || tr.AgentType == nil || *tr.AgentType != fixtureAgentType {
				t.Errorf("child native fields = %v %v, want %s %s", tr.NativeAgentID, tr.AgentType, fixtureAgentID, fixtureAgentType)
			}
		}
	})
	t.Run("trace_ref_v1 catalog without subagent_fields_v1", func(t *testing.T) {
		catalog := shipClaudeFixtures(t, []string{keiruntime.FeatureTraceRefV1})
		rootRun := recordTraces(t, catalog, fixtureRootRead)[0].AgentRunID
		for _, tr := range recordTraces(t, catalog, fixtureSubagentRead) {
			if tr.ParentAgentRunID == nil || *tr.ParentAgentRunID != rootRun || tr.Linkage != "hook" || tr.AgentRunID == rootRun {
				t.Errorf("child trace = %+v, want a child of %s with linkage hook", tr, rootRun)
			}
		}
		for _, body := range catalog.bodies {
			if bytes.Contains(body, []byte(fixtureAgentID)) || bytes.Contains(body, []byte(fixtureAgentType)) {
				t.Fatalf("native subagent fields sent without subagent_fields_v1: %s", body)
			}
		}
	})
	t.Run("old catalog", func(t *testing.T) {
		catalog := shipClaudeFixtures(t, nil)
		for _, body := range catalog.bodies {
			for _, forbidden := range []string{`"trace"`, fixtureAgentID, fixtureAgentType, `"linkage"`} {
				if bytes.Contains(body, []byte(forbidden)) {
					t.Fatalf("old catalog request carries %s: %s", forbidden, body)
				}
			}
		}
	})
}
