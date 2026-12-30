package runtime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/google/uuid"
)

// canonicalCatalog fakes the I5 audit:flush handler's first-wins behaviour
// (kei-policy-catalog#654, AuditFlushResponse): it already holds a trace
// session and root run for every session it is told about, so whatever the
// runtime submits loses, and the response lists each pair in
// canonical_sessions and canonical_runs as {submitted, canonical}. Stored
// records are rewritten to the canonical IDs, as the catalog does.
type canonicalCatalog struct {
	// fixed, when set, is the canonical ID reported for every submitted
	// value (used to send invalid canonicals). Otherwise the catalog mints
	// one canonical per submitted ID the first time it sees it. oldShape
	// answers as a pre-I5 catalog, with counts only.
	fixed    *string
	oldShape bool

	mu        sync.Mutex
	submitted [][]wireTraceRef // per audit:flush request, the trace sent
	canon     map[string]string
	kept      map[string]bool // canonical values the catalog holds
}

func (c *canonicalCatalog) canonical(submitted string) string {
	if c.fixed != nil {
		return *c.fixed
	}
	if c.kept[submitted] {
		return submitted
	}
	if v, ok := c.canon[submitted]; ok {
		return v
	}
	v := uuid.Must(uuid.NewV7()).String()
	c.canon[submitted], c.kept[v] = v, true
	return v
}

type wireTraceRef struct {
	TraceSessionID   string  `json:"trace_session_id"`
	AgentRunID       string  `json:"agent_run_id"`
	ParentAgentRunID *string `json:"parent_agent_run_id"`
}

type canonicalPair struct {
	Submitted string `json:"submitted"`
	Canonical string `json:"canonical"`
}

func (c *canonicalCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path != auditFlushPath {
		_ = json.NewEncoder(w).Encode(map[string]int{"received": 0})
		return
	}
	var env struct {
		Records []struct {
			Trace *wireTraceRef `json:"trace"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.canon == nil {
		c.canon, c.kept = map[string]string{}, map[string]bool{}
	}
	var sent []wireTraceRef
	sessions, runs := []canonicalPair{}, []canonicalPair{}
	seen := map[canonicalPair]bool{}
	for _, rec := range env.Records {
		if rec.Trace == nil {
			continue
		}
		sent = append(sent, *rec.Trace)
		for _, p := range []struct {
			pair canonicalPair
			list *[]canonicalPair
		}{
			{canonicalPair{rec.Trace.TraceSessionID, c.canonical(rec.Trace.TraceSessionID)}, &sessions},
			{canonicalPair{rec.Trace.AgentRunID, c.canonical(rec.Trace.AgentRunID)}, &runs},
		} {
			if p.pair.Submitted != p.pair.Canonical && !seen[p.pair] {
				seen[p.pair] = true
				*p.list = append(*p.list, p.pair)
			}
		}
	}
	c.submitted = append(c.submitted, sent)
	n := len(env.Records)
	resp := map[string]any{"upserted": n, "received": n, "skipped": 0}
	if !c.oldShape {
		resp["canonical_sessions"], resp["canonical_runs"] = sessions, runs
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// shipTwice ships lines, then the same lines again, through one collector
// with one session resolver, as two flushes of the serve daemon. It returns
// the number of requests the catalog got during the first run (decisions and
// harness records go in separate audit:flush requests).
type canonicalResultClient struct{ result DecisionFlushResult }

func (c canonicalResultClient) Flush(context.Context, []DecisionEvent) (DecisionFlushResult, error) {
	return c.result, nil
}

func TestCollectorRegistryAcknowledgesOnlyAcceptedDecisionIDs(t *testing.T) {
	accepted := uuid.MustParse(coordSessionA)
	rejected := uuid.MustParse("0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d50")
	registry := NewCanonicalSessionRegistry()
	collector := NewCollector(filepath.Join(t.TempDir(), "audit.jsonl"), nil, 1)
	collector.CanonicalSessions = registry
	collector.FlushClient = canonicalResultClient{result: DecisionFlushResult{Upserted: 1, Accepted: []traceref.TraceRef{{TraceSessionID: accepted, AgentRunID: accepted, Linkage: traceref.LinkageNone}}}}
	traces := []DecisionEvent{
		{Trace: &traceref.TraceRef{TraceSessionID: accepted, AgentRunID: accepted, Linkage: traceref.LinkageNone}},
		{Trace: &traceref.TraceRef{TraceSessionID: rejected, AgentRunID: rejected, Linkage: traceref.LinkageNone}},
	}
	if _, err := collector.flushBatch(context.Background(), parsedBatch{decisions: traces}, &skippedRecords{}); err != nil {
		t.Fatal(err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), accepted.String()); err != nil || !ok {
		t.Fatalf("accepted normal ID canonical=%v err=%v", ok, err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), rejected.String()); err != nil || ok {
		t.Fatalf("rejected ID canonical=%v err=%v; want unacknowledged", ok, err)
	}
}

func TestCanonicalRegistryPersistenceFailureDoesNotFailCoreAuditFlush(t *testing.T) {
	registry := NewCanonicalSessionRegistry()
	registry.path = filepath.Join(t.TempDir(), "missing-parent", "canonical.json")
	collector := NewCollector(filepath.Join(t.TempDir(), "audit.jsonl"), nil, 1)
	collector.CanonicalSessions = registry
	collector.FlushClient = canonicalResultClient{result: DecisionFlushResult{Upserted: 1, Canonical: CanonicalIDs{Sessions: []CanonicalID{{Submitted: coordSessionA, Canonical: coordSessionA}}}}}
	trace := &traceref.TraceRef{TraceSessionID: uuid.MustParse(coordSessionA), AgentRunID: uuid.MustParse(coordSessionA), Linkage: traceref.LinkageNone}
	if _, err := collector.flushBatch(context.Background(), parsedBatch{decisions: []DecisionEvent{{Trace: trace}}}, &skippedRecords{}); err != nil {
		t.Fatalf("optional transcript registry failure failed the audit flush: %v", err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), coordSessionA); err == nil || ok {
		t.Fatalf("registry failure did not remain fail-closed: canonical=%v err=%v", ok, err)
	}
}

func TestCollectorHandsSuccessfulCanonicalFlushToTranscriptRegistry(t *testing.T) {
	submittedSession := uuid.MustParse("0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e")
	canonicalSession := uuid.MustParse("0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4f")
	submittedRun := uuid.MustParse("0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70")
	canonicalRun := uuid.MustParse("0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f71")
	registry := NewCanonicalSessionRegistry()
	collector := NewCollector(filepath.Join(t.TempDir(), "audit.jsonl"), nil, 1)
	collector.CanonicalSessions = registry
	collector.FlushClient = canonicalResultClient{result: DecisionFlushResult{Upserted: 1, Accepted: []traceref.TraceRef{{TraceSessionID: submittedSession, AgentRunID: submittedRun, Linkage: traceref.LinkageNone}}, Canonical: CanonicalIDs{
		Sessions: []CanonicalID{{Submitted: submittedSession.String(), Canonical: canonicalSession.String()}},
		Runs:     []CanonicalID{{Submitted: submittedRun.String(), Canonical: canonicalRun.String()}},
	}}}
	trace := &traceref.TraceRef{TraceSessionID: submittedSession, AgentRunID: submittedRun, Linkage: traceref.LinkageNone}
	_, err := collector.flushBatch(context.Background(), parsedBatch{decisions: []DecisionEvent{{Trace: trace}}}, &skippedRecords{})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := registry.IsCanonicalSession(context.Background(), submittedSession.String()); err != nil || ok {
		t.Fatalf("submitted alias canonical=%v err=%v", ok, err)
	}
	resolved, ready, err := registry.ResolveCanonicalTrace(context.Background(), *trace)
	if err != nil || !ready {
		t.Fatalf("canonical trace ready=%v err=%v", ready, err)
	}
	if resolved.TraceSessionID != canonicalSession || resolved.AgentRunID != canonicalRun {
		t.Fatalf("resolved trace = %+v", resolved)
	}
}

func shipTwice(t *testing.T, catalog http.Handler, lines []string, requests func() int) (firstRun int) {
	t.Helper()
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "audit", "harness-tool.jsonl")
	spool := NewPrivateAuditSpool(path, 0)
	cfg := fakeCollectorConfig{token: "tok", controlPlane: server.URL}
	c := NewCollector(path, NewABACFlushClientFromConfig(cfg, time.Second), 100)
	c.HarnessAuditClient = NewHarnessAuditFlushClientFromConfig(cfg, time.Second)
	var features CatalogFeatures
	features.Set([]string{FeatureTraceRefV1, FeatureSubagentFieldsV1})
	c.EnableTraceStamping(NewTraceStamper(sessionid.New(), &features))
	for range 2 {
		for _, line := range lines {
			class := EventClassDecision
			if json.Valid([]byte(line)) && string(mustField(t, line, "event_class")) == `"harness_tool"` {
				class = EventClassHarnessTool
			}
			if err := spool.Append(class, []byte(line)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatalf("collector run: %v", err)
		}
		if firstRun == 0 {
			firstRun = requests()
		}
	}
	return firstRun
}

func (c *canonicalCatalog) requests() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.submitted)
}

// traces flattens the traces the catalog got in requests [from, to).
func (c *canonicalCatalog) traces(from, to int) []wireTraceRef {
	var out []wireTraceRef
	for _, req := range c.submitted[from:to] {
		out = append(out, req...)
	}
	return out
}

func mustField(t *testing.T, line, key string) json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatal(err)
	}
	return m[key]
}

// TestCollectorAdoptsCanonicalIDs: the catalog reports that the submitted
// trace session and root run lost to earlier ones (canonical_sessions,
// canonical_runs); the next flush sends the canonical IDs, for the harness
// session and for the SDK session alike.
func TestCollectorAdoptsCanonicalIDs(t *testing.T) {
	catalog := &canonicalCatalog{}
	n := shipTwice(t, catalog, []string{traceHarnessClaude, traceDecisionSDK}, catalog.requests)
	first, later := catalog.traces(0, n), catalog.traces(n, len(catalog.submitted))
	if len(first) != 2 || len(later) != 2 {
		t.Fatalf("flushes carried %d and %d traced records, want 2 each", len(first), len(later))
	}
	for i, tr := range later {
		if !catalog.kept[tr.TraceSessionID] || !catalog.kept[tr.AgentRunID] {
			t.Errorf("later record %d trace = %+v, want the catalog's canonical IDs", i, tr)
		}
		if tr.TraceSessionID != catalog.canon[first[i].TraceSessionID] || tr.AgentRunID != catalog.canon[first[i].AgentRunID] {
			t.Errorf("later record %d = %+v, want the canonicals of %+v", i, tr, first[i])
		}
	}
	if later[0].TraceSessionID == later[1].TraceSessionID {
		t.Error("the harness and SDK sessions were merged")
	}
}

// A subagent's parent is the root run, so after the root run is adopted the
// child's parent_agent_run_id is the canonical root run too.
func TestCollectorAdoptedRootIsTheChildsParent(t *testing.T) {
	catalog := &canonicalCatalog{}
	child := `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_registered":true,"harness_session_id":"sess-claude-1","session_id":"ks_shared","agent_id":"sub-1","agent_type":"Explore","tool_use_id":"tu-9","phase":"pre","tool":"shell","args_digest":"sha256:abc","native_decision":"allow","observed_at":"2026-12-17T12:00:00Z"}`
	// The catalog renames only the root run; the child keeps its own ID.
	n := shipTwice(t, &rootOnly{catalog}, []string{traceHarnessClaude, child}, catalog.requests)
	last := catalog.traces(n, len(catalog.submitted))
	var sawChild bool
	for _, tr := range last {
		if tr.ParentAgentRunID != nil {
			sawChild = true
			if *tr.ParentAgentRunID != rootOnlyRun {
				t.Errorf("child parent = %s, want the adopted root %s", *tr.ParentAgentRunID, rootOnlyRun)
			}
		}
	}
	if !sawChild {
		t.Fatal("no child record in the last flush")
	}
}

var rootOnlyRun = uuid.Must(uuid.NewV7()).String()

// rootOnly reports the root run (the first run the catalog sees in a batch
// with no parent) as losing to rootOnlyRun, and nothing for child runs.
type rootOnly struct{ c *canonicalCatalog }

func (h *rootOnly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path != auditFlushPath {
		_ = json.NewEncoder(w).Encode(map[string]int{"received": 0})
		return
	}
	var env struct {
		Records []struct {
			Trace *wireTraceRef `json:"trace"`
		} `json:"records"`
	}
	_ = json.Unmarshal(body, &env)
	var sent []wireTraceRef
	runs := []canonicalPair{}
	for _, rec := range env.Records {
		if rec.Trace == nil {
			continue
		}
		sent = append(sent, *rec.Trace)
		if rec.Trace.ParentAgentRunID == nil && rec.Trace.AgentRunID != rootOnlyRun {
			runs = append(runs, canonicalPair{rec.Trace.AgentRunID, rootOnlyRun})
		}
	}
	h.c.mu.Lock()
	h.c.submitted = append(h.c.submitted, sent)
	h.c.mu.Unlock()
	n := len(env.Records)
	_ = json.NewEncoder(w).Encode(map[string]any{"upserted": n, "received": n, "skipped": 0, "canonical_sessions": []canonicalPair{}, "canonical_runs": runs})
}

// A pre-I5 catalog answers with counts only; the runtime keeps its IDs.
func TestCollectorWithoutCanonicalsKeepsItsIDs(t *testing.T) {
	catalog := &canonicalCatalog{oldShape: true}
	n := shipTwice(t, catalog, []string{traceHarnessClaude}, catalog.requests)
	first, last := catalog.traces(0, n)[0], catalog.traces(n, len(catalog.submitted))[0]
	if first != last {
		t.Fatalf("IDs changed without canonicals: %+v then %+v", first, last)
	}
}

// Canonical values that break the §1 wire rule are never adopted.
func TestCollectorIgnoresInvalidCanonicals(t *testing.T) {
	for _, bad := range []string{"not-a-uuid", uuid.NewString(), "0193F6A2-7C1E-7B3A-9D2E-4F8A1C2B3D4E", ""} {
		t.Run(bad, func(t *testing.T) {
			catalog := &canonicalCatalog{fixed: &bad}
			n := shipTwice(t, catalog, []string{traceHarnessClaude}, catalog.requests)
			first, last := catalog.traces(0, n)[0], catalog.traces(n, len(catalog.submitted))[0]
			if first != last {
				t.Fatalf("adopted an invalid canonical %q: %+v then %+v", bad, first, last)
			}
		})
	}
}
