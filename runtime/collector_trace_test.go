package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/google/uuid"
)

// Spool fixtures, in spool order. A Claude Code hook record and a socket
// decision share the ks_ token ks_shared, so the decision joins the harness
// session; ks_sdk is an SDK-only session.
const (
	traceHarnessClaude = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_registered":true,"harness_session_id":"sess-claude-1","session_id":"ks_shared","tool_use_id":"tu-1","phase":"pre","tool":"shell","args_digest":"sha256:abc","native_decision":"allow","observed_at":"2026-12-17T12:00:00Z"}`
	traceHarnessCodex  = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"codex","harness_registered":true,"harness_session_id":"sess-codex-1","tool_use_id":"tu-2","phase":"pre","tool":"shell","args_digest":"sha256:def","native_decision":"unknown","observed_at":"2026-12-17T12:00:01Z"}`
	traceDecisionShare = `{"span_id":"span-shared","invoked_at":"2026-12-17T12:00:02Z","invoking_subject":"user:u-1","delegation_depth":0,"agent_id":"agent-7","framework":"agentware","tool_name":"web_search","resources_touched":[],"decision":"allow","bundle_state":"fresh","session_id":"ks_shared"}`
	traceDecisionSDK   = `{"span_id":"span-sdk","invoked_at":"2026-12-17T12:00:03Z","invoking_subject":"user:u-1","delegation_depth":0,"agent_id":"agent-7","framework":"agentware","tool_name":"web_search","resources_touched":[],"decision":"deny","bundle_state":"fresh","reason_code":"no_matching_policy","session_id":"ks_sdk"}`
	// A record written before this runtime: no session at all.
	traceDecisionNoSession = `{"span_id":"span-cli","invoked_at":"2026-12-17T12:00:04Z","invoking_subject":"user:u-1","delegation_depth":0,"agent_id":"agent-7","framework":"cli","tool_name":"web_search","resources_touched":[],"decision":"allow","bundle_state":"fresh"}`
)

// Post-call hook records (ADR-054 I3): one per outcome row. The failed
// record also carries a stray raw error field, which the hook never writes,
// to prove the flush mappers cannot forward error text.
const (
	outcomeHarnessDeny    = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-deny","tool_use_id":"tu-o1","phase":"decision","tool":"shell","args_digest":"sha256:o1","native_decision":"deny","observed_at":"2026-12-17T12:00:05Z"}`
	outcomeHarnessOK      = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-ok","tool_use_id":"tu-o2","phase":"post","tool":"shell","args_digest":"sha256:o2","native_decision":"executed","result":{"duration_ms":12},"observed_at":"2026-12-17T12:00:06Z"}`
	outcomeHarnessExit    = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-exit","tool_use_id":"tu-o3","phase":"post","tool":"shell","args_digest":"sha256:o3","native_decision":"executed","failed":true,"error":"Exit code 2\nsecret-raw-error","result":{"exit_code":2,"duration_ms":40},"observed_at":"2026-12-17T12:00:07Z"}`
	outcomeHarnessTimeout = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-timeout","tool_use_id":"tu-o4","phase":"post","tool":"shell","args_digest":"sha256:o4","native_decision":"executed","failed":true,"result":{"exit_code":143,"timed_out":true,"duration_ms":120000},"observed_at":"2026-12-17T12:00:08Z"}`
	outcomeHarnessCancel  = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-cancel","tool_use_id":"tu-o5","phase":"post","tool":"shell","args_digest":"sha256:o5","native_decision":"executed","failed":true,"result":{"interrupted":true},"observed_at":"2026-12-17T12:00:09Z"}`
	outcomeHarnessUnknown = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-out-unknown","tool_use_id":"tu-o6","phase":"post","tool":"shell","args_digest":"sha256:o6","native_decision":"executed","failed":true,"result":{},"observed_at":"2026-12-17T12:00:10Z"}`
	outcomeHarnessOpen    = `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"opencode","harness_session_id":"sess-out-open","tool_use_id":"tu-o7","phase":"post","tool":"shell","args_digest":"sha256:o7","native_decision":"executed","observed_at":"2026-12-17T12:00:11Z"}`
)

var traceSpoolLines = []string{traceHarnessClaude, traceHarnessCodex, traceDecisionShare, traceDecisionSDK, traceDecisionNoSession,
	outcomeHarnessDeny, outcomeHarnessOK, outcomeHarnessExit, outcomeHarnessTimeout, outcomeHarnessCancel, outcomeHarnessUnknown, outcomeHarnessOpen}

// Field sets an older catalog accepts (DisallowUnknownFields in its flush
// handlers): the decision and harness audit records as they were before
// trace_ref_v1, and the skill-tool-mappings ingest event.
var (
	oldDecisionFields = fieldSet("span_id", "invoked_at", "invoking_subject", "parent_span", "delegation_depth",
		"agent_id", "agent_version", "framework", "tool_name", "tool_args_digest", "resources_touched", "decision",
		"policy_id", "policy_reason", "org_id", "workspace_id", "policy_bundle_version", "policy_bundle_digest",
		"policy_revision", "bundle_state", "deny_source", "reason_code", "caller_harness", "caller_origin",
		"caller_session_ref", "credential_kind", "connector_id", "connector_capability", "args_ciphertext",
		"recipient_key_ids", "subject_source")
	oldHarnessAuditFields = fieldSet("event_class", "harness_agent_id", "harness_kind", "tool", "skill", "phase",
		"native_decision", "args_digest", "resources_touched", "digest_key_id", "args_ciphertext", "recipient_key_ids",
		"harness_session_id", "tool_use_id", "observed_at", "caller_harness", "caller_session_ref")
	ingestFields      = fieldSet("tool", "skill", "harness_kind", "observed_at")
	traceRefV1Fields  = fieldSet("trace", "session_ref")
	outcomeV1Fields   = fieldSet("outcome", "error_code", "error_category", "duration_ms")
	ksRefPattern      = "ks:"
	auditFlushPath    = "/api/v1/runtime/audit:flush"
	ingestPath        = "/api/v1/runtime/harness-tool-events:batchCreate"
	traceRefV1Catalog = []string{FeatureTraceRefV1}
)

func fieldSet(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// strictCatalog is a fake catalog whose flush handlers reject unknown
// fields with a 400, as the real ones do. It accepts the trace_ref_v1
// fields only when it advertises the feature.
type strictCatalog struct {
	features []string

	mu       sync.Mutex
	statuses []int
	audit    []map[string]json.RawMessage
	bodies   [][]byte
}

func (c *strictCatalog) allowed(base map[string]bool) map[string]bool {
	out := make(map[string]bool, len(base)+len(traceRefV1Fields)+len(outcomeV1Fields))
	for k := range base {
		out[k] = true
	}
	for _, f := range c.features {
		extra := map[string]map[string]bool{FeatureTraceRefV1: traceRefV1Fields, FeatureOutcomeV1: outcomeV1Fields}[f]
		for k := range extra {
			out[k] = true
		}
	}
	return out
}

func (c *strictCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	status, n := http.StatusOK, 0
	var envelope map[string][]map[string]json.RawMessage
	if json.Unmarshal(body, &envelope) != nil {
		status = http.StatusBadRequest
	}
	key, allowedFor := "records", func(rec map[string]json.RawMessage) map[string]bool {
		if string(rec["event_class"]) == `"harness_tool"` {
			return c.allowed(oldHarnessAuditFields)
		}
		return c.allowed(oldDecisionFields)
	}
	if r.URL.Path == ingestPath {
		key, allowedFor = "events", func(map[string]json.RawMessage) map[string]bool { return ingestFields }
	}
	for _, rec := range envelope[key] {
		allowed := allowedFor(rec)
		for field := range rec {
			if !allowed[field] {
				status = http.StatusBadRequest
			}
		}
	}
	n = len(envelope[key])
	c.mu.Lock()
	c.statuses = append(c.statuses, status)
	c.bodies = append(c.bodies, body)
	if r.URL.Path == auditFlushPath && status == http.StatusOK {
		c.audit = append(c.audit, envelope[key]...)
	}
	c.mu.Unlock()
	if status != http.StatusOK {
		http.Error(w, `{"error":{"status":"INVALID_ARGUMENT","message":"unknown field"}}`, status)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]int{"upserted": n, "received": n, "skipped": 0})
}

// runTraceCollector ships traceSpoolLines through a collector with trace
// stamping enabled, against catalog. features is what the runtime last heard
// from the catalog (whoami or heartbeat).
func runTraceCollector(t *testing.T, catalog *strictCatalog, features []string, sessions *sessionid.Resolver) {
	t.Helper()
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "audit", "harness-tool.jsonl")
	spool := NewPrivateAuditSpool(path, 0)
	for _, line := range traceSpoolLines {
		class := EventClassDecision
		if bytes.Contains([]byte(line), []byte(`"event_class":"harness_tool"`)) {
			class = EventClassHarnessTool
		}
		if err := spool.Append(class, []byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	cfg := fakeCollectorConfig{token: "tok", controlPlane: server.URL}
	c := NewCollector(path, NewABACFlushClientFromConfig(cfg, time.Second), 100)
	c.HarnessToolClient = NewHarnessToolFlushClientFromConfig(cfg, time.Second)
	c.HarnessAuditClient = NewHarnessAuditFlushClientFromConfig(cfg, time.Second)
	var advertised CatalogFeatures
	advertised.Set(features)
	c.EnableTraceStamping(NewTraceStamper(sessions, &advertised))
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatalf("collector run: %v", err)
	}
}

func auditRecordByKey(t *testing.T, recs []map[string]json.RawMessage, key, value string) map[string]json.RawMessage {
	t.Helper()
	for _, r := range recs {
		if string(r[key]) == `"`+value+`"` {
			return r
		}
	}
	t.Fatalf("no audit record with %s=%s", key, value)
	return nil
}

func decodeTrace(t *testing.T, rec map[string]json.RawMessage) map[string]string {
	t.Helper()
	raw, ok := rec["trace"]
	if !ok {
		t.Fatalf("record has no trace: %v", keys(rec))
	}
	var tr map[string]string
	if err := json.Unmarshal(raw, &tr); err != nil {
		t.Fatalf("trace %s: %v", raw, err)
	}
	for _, f := range []string{"trace_session_id", "agent_run_id"} {
		id, err := uuid.Parse(tr[f])
		if err != nil || id.Version() != 7 || id.String() != tr[f] {
			t.Fatalf("trace %s = %q breaks the wire rule", f, tr[f])
		}
	}
	return tr
}

func keys(m map[string]json.RawMessage) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// TestOldCatalogGetsNoNewFields: a catalog that advertises no contract
// features (whoami and heartbeat without contract_features) gets byte-for-byte
// the old record shapes, so its strict handlers never answer 400.
func TestOldCatalogGetsNoNewFields(t *testing.T) {
	catalog := &strictCatalog{}
	runTraceCollector(t, catalog, nil, sessionid.New())
	for i, status := range catalog.statuses {
		if status != http.StatusOK {
			t.Fatalf("request %d got %d from the old catalog: %s", i, status, catalog.bodies[i])
		}
	}
	if len(catalog.audit) != len(traceSpoolLines) {
		t.Fatalf("old catalog stored %d audit records, want %d", len(catalog.audit), len(traceSpoolLines))
	}
	for _, body := range catalog.bodies {
		for _, forbidden := range []string{`"trace"`, `"session_ref"`, "ks_", ksRefPattern,
			`"outcome"`, `"error_code"`, `"error_category"`, `"duration_ms"`, `"result"`, "secret-raw-error"} {
			if bytes.Contains(body, []byte(forbidden)) {
				t.Fatalf("old catalog request carries %s: %s", forbidden, body)
			}
		}
	}
}

// TestTraceRefV1CatalogGetsTrace: a catalog that advertises trace_ref_v1
// gets trace and the hashed session_ref on decision and harness records.
func TestTraceRefV1CatalogGetsTrace(t *testing.T) {
	catalog := &strictCatalog{features: traceRefV1Catalog}
	runTraceCollector(t, catalog, traceRefV1Catalog, sessionid.New())
	for i, status := range catalog.statuses {
		if status != http.StatusOK {
			t.Fatalf("request %d got %d: %s", i, status, catalog.bodies[i])
		}
	}
	claude := auditRecordByKey(t, catalog.audit, "harness_session_id", "sess-claude-1")
	codex := auditRecordByKey(t, catalog.audit, "harness_session_id", "sess-codex-1")
	shared := auditRecordByKey(t, catalog.audit, "span_id", "span-shared")
	sdk := auditRecordByKey(t, catalog.audit, "span_id", "span-sdk")
	cli := auditRecordByKey(t, catalog.audit, "span_id", "span-cli")

	claudeTrace, codexTrace := decodeTrace(t, claude), decodeTrace(t, codex)
	sharedTrace, sdkTrace := decodeTrace(t, shared), decodeTrace(t, sdk)
	cases := []struct {
		name string
		got  string
		want string
	}{
		{name: "claude root run linkage", got: claudeTrace["linkage"], want: "none"},
		{name: "codex cannot report a parent", got: codexTrace["linkage"], want: "unknown"},
		{name: "sdk root run linkage", got: sdkTrace["linkage"], want: "none"},
		{name: "decision sharing the harness ks_ joins its session", got: sharedTrace["trace_session_id"], want: claudeTrace["trace_session_id"]},
		{name: "decision sharing the harness ks_ joins its root run", got: sharedTrace["agent_run_id"], want: claudeTrace["agent_run_id"]},
		{name: "harness session_ref is the hashed ks_", got: string(claude["session_ref"]), want: `"` + sessionid.KSRef("ks_shared") + `"`},
		{name: "sdk session_ref is the hashed ks_", got: string(sdk["session_ref"]), want: `"` + sessionid.KSRef("ks_sdk") + `"`},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, tc.got, tc.want)
		}
	}
	if sdkTrace["trace_session_id"] == claudeTrace["trace_session_id"] || codexTrace["trace_session_id"] == claudeTrace["trace_session_id"] {
		t.Error("distinct sessions share a trace_session_id")
	}
	if _, ok := codex["session_ref"]; ok {
		t.Error("codex record without a ks_ token carries session_ref")
	}
	if _, ok := cli["trace"]; ok {
		t.Error("a record with no session key was stamped")
	}
	for _, body := range catalog.bodies {
		if bytes.Contains(body, []byte("ks_")) {
			t.Fatalf("a request carries a raw ks_ token: %s", body)
		}
	}
}

// TestTraceStampingWithoutAResolver: a collector with no session resolver
// (the standalone kei-proxy collector) never sends trace, even to a catalog
// that advertises it.
func TestTraceStampingWithoutAResolver(t *testing.T) {
	catalog := &strictCatalog{features: traceRefV1Catalog}
	runTraceCollector(t, catalog, traceRefV1Catalog, nil)
	for _, body := range catalog.bodies {
		if bytes.Contains(body, []byte(`"trace"`)) || bytes.Contains(body, []byte("ks_")) {
			t.Fatalf("request carries trace or a raw ks_ without a resolver: %s", body)
		}
	}
}

// Golden records per class: what the collector sends to a trace_ref_v1
// catalog. Minted IDs are checked against the wire rule, then replaced by the
// golden's placeholders.
func TestTraceGoldenRecords(t *testing.T) {
	catalog := &strictCatalog{features: traceRefV1Catalog}
	runTraceCollector(t, catalog, traceRefV1Catalog, sessionid.New())
	cases := []struct {
		golden string
		key    string
		value  string
	}{
		{golden: "decision_record.json", key: "span_id", value: "span-sdk"},
		{golden: "harness_tool_record.json", key: "harness_session_id", value: "sess-claude-1"},
	}
	for _, tc := range cases {
		t.Run(tc.golden, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("..", "docs", "contracts", "golden", tc.golden))
			if err != nil {
				t.Fatal(err)
			}
			var want map[string]any
			if err := json.Unmarshal(raw, &want); err != nil {
				t.Fatalf("golden %s: %v", tc.golden, err)
			}
			rec := auditRecordByKey(t, catalog.audit, tc.key, tc.value)
			decodeTrace(t, rec)
			gotRaw, _ := json.Marshal(rec)
			var got map[string]any
			_ = json.Unmarshal(gotRaw, &got)
			wantTrace, _ := want["trace"].(map[string]any)
			gotTrace, _ := got["trace"].(map[string]any)
			if wantTrace == nil || gotTrace == nil {
				t.Fatalf("trace missing: got %v want %v", got["trace"], want["trace"])
			}
			for _, f := range []string{"trace_session_id", "agent_run_id"} {
				gotTrace[f] = wantTrace[f]
			}
			if !reflect.DeepEqual(got, want) {
				pretty, _ := json.MarshalIndent(got, "", "  ")
				t.Fatalf("record differs from %s:\n%s", tc.golden, pretty)
			}
		})
	}
}

// A spool record that already names trace or session_ref (a forged or future
// hook record) never reaches an old catalog with them, and a trace_ref_v1
// catalog gets the collector's stamp instead of the spool's values.
func TestSpoolTraceFieldsAreNeverForwarded(t *testing.T) {
	forged := `{"event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"sess-forged","session_id":"ks_f","phase":"pre","tool":"shell","args_digest":"sha256:abc","native_decision":"allow","observed_at":"2026-12-17T12:00:00Z","trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","linkage":"none"},"session_ref":"ks:forged"}`
	forgedDecision := `{"span_id":"span-forged","invoked_at":"2026-12-17T12:00:02Z","invoking_subject":"user:u-1","delegation_depth":0,"agent_id":"agent-7","framework":"agentware","tool_name":"web_search","resources_touched":[],"decision":"allow","bundle_state":"fresh","trace":{"trace_session_id":"0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e","agent_run_id":"0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70","linkage":"none"},"session_ref":"ks:forged"}`
	for _, tc := range []struct {
		name     string
		features []string
	}{{"old catalog", nil}, {"trace_ref_v1 catalog", traceRefV1Catalog}} {
		t.Run(tc.name, func(t *testing.T) {
			var f CatalogFeatures
			f.Set(tc.features)
			b := parseBatch([]string{forged, forgedDecision})
			NewTraceStamper(sessionid.New(), &f).stampBatch(&b)
			rec, ok := harnessAuditRecordFrom(b.harnessTool[0])
			if !ok {
				t.Fatal("harness record dropped")
			}
			harness, _ := json.Marshal(rec)
			decision, _ := json.Marshal(b.decisions[0])
			for _, body := range [][]byte{harness, decision} {
				if bytes.Contains(body, []byte("ks:forged")) || bytes.Contains(body, []byte("0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e")) {
					t.Fatalf("spool trace values forwarded: %s", body)
				}
				if tc.features == nil && (bytes.Contains(body, []byte(`"trace"`)) || bytes.Contains(body, []byte(`"session_ref"`))) {
					t.Fatalf("old catalog record carries trace fields: %s", body)
				}
			}
			if tc.features != nil && (rec.Trace == nil || rec.SessionRef != sessionid.KSRef("ks_f")) {
				t.Fatalf("trace_ref_v1 harness record = trace %v session_ref %q, want the collector's stamp", rec.Trace, rec.SessionRef)
			}
		})
	}
}
