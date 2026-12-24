package runtime_test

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

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// The goldens are POST /v1/authorize bodies captured from Agentware's Go
// socket client at aeaf95eb (Agentware pull request 472): a root
// CallerContext and one Delegate() of it. The Python and TypeScript clients
// send the same trace object.
const (
	sdkRootRun  = "01a28a6d-3c65-704a-b8aa-639b7cdb5619"
	sdkChildRun = "01a28a6d-3c65-704e-baf5-39d7f83cbea8"
)

func agentwareAuthorize(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "agentware_authorize_trace_"+name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type flushedDecision struct {
	SpanID     string             `json:"span_id"`
	Trace      *traceref.TraceRef `json:"trace"`
	SessionRef string             `json:"session_ref"`
	// SpawnedBy is the spool-only field: a flushed record never carries it.
	SpawnedBy json.RawMessage `json:"spawned_by"`
}

// flushDecisions ships spool lines through a stamping collector to a catalog
// advertising features, and returns the flushed decision records and bodies.
func flushDecisions(t *testing.T, lines []json.RawMessage, sessions *sessionid.Resolver, features ...string) ([]flushedDecision, string) {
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
	c.EnableTraceStamping(keiruntime.NewTraceStamper(sessions, &advertised))
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatalf("collector run: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(records) != len(lines) {
		t.Fatalf("catalog got %d records, want %d", len(records), len(lines))
	}
	return records, bodies.String()
}

// authorizeSDKTree posts the SDK's root and child requests, then one without
// trace, in one named session, and returns the session and the spool lines.
func authorizeSDKTree(t *testing.T) (string, []json.RawMessage) {
	t.Helper()
	var lines []json.RawMessage
	_, h := multiSessionPDP(t, &perSubjectI11{}, func(data json.RawMessage) { lines = append(lines, bytes.Clone(data)) })
	id := createSession(t, h, "ext-alice")
	for _, body := range []string{
		agentwareAuthorize(t, "root"), agentwareAuthorize(t, "child"),
		`{"schema":"kei.authorize-request/v1","tool":"web_search"}`,
	} {
		rec := sessionRequest(h, http.MethodPost, "/v1/authorize", id, body)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"decision":"permit"`) {
			t.Fatalf("authorize = %d %s, want 200 permit for %s", rec.Code, rec.Body.String(), body)
		}
	}
	if len(lines) != 3 {
		t.Fatalf("emitted %d audit events, want 3", len(lines))
	}
	return id, lines
}

// TestSocketAuthorizeSDKTraceReachesTheAuditRecord: the SDK's run IDs sent on
// the socket are the run IDs on the flushed decision records, in the daemon's
// trace session for the ks_ session (ADR-054 §2-§4, I8).
func TestSocketAuthorizeSDKTraceReachesTheAuditRecord(t *testing.T) {
	ks, lines := authorizeSDKTree(t)
	sessions := sessionid.New()
	recs, body := flushDecisions(t, lines, sessions, keiruntime.FeatureTraceRefV1)
	if strings.Contains(body, ks) {
		t.Fatal("the flush carries the raw ks_ token")
	}
	session, err := sessions.Resolve(sessionid.Request{KSToken: ks})
	if err != nil {
		t.Fatal(err)
	}
	for i, r := range recs {
		if r.Trace == nil {
			t.Fatalf("record %d has no trace", i)
		}
		if r.Trace.TraceSessionID != session.TraceSessionID || r.SessionRef != sessionid.KSRef(ks) {
			t.Errorf("record %d is in session %s (%s), want the daemon's %s", i, r.Trace.TraceSessionID, r.SessionRef, session.TraceSessionID)
		}
	}
	root, child, untraced := recs[0].Trace, recs[1].Trace, recs[2].Trace
	if root.AgentRunID.String() != sdkRootRun || root.ParentAgentRunID != nil || root.Linkage != traceref.LinkageNone {
		t.Errorf("root trace = %+v, want run %s, no parent, linkage none", root, sdkRootRun)
	}
	if child.AgentRunID.String() != sdkChildRun || child.ParentAgentRunID == nil || child.ParentAgentRunID.String() != sdkRootRun || child.Linkage != traceref.LinkageSDK {
		t.Errorf("child trace = %+v, want run %s, parent %s, linkage sdk", child, sdkChildRun, sdkRootRun)
	}
	// A request without trace keeps the daemon's own root run.
	daemonRoot, err := sessions.RunID(session.TraceSessionID, sessionid.RootRun)
	if err != nil {
		t.Fatal(err)
	}
	if untraced.AgentRunID != daemonRoot || untraced.ParentAgentRunID != nil || untraced.Linkage != traceref.LinkageNone {
		t.Errorf("untraced record = %+v, want the daemon's root run %s", untraced, daemonRoot)
	}
}

// TestSocketAuthorizeSDKTraceIsNotSentToAnOldCatalog: the spool now holds the
// SDK's trace, but a catalog without trace_ref_v1 (strict decoding) and a
// collector without a session map must never send it.
func TestSocketAuthorizeSDKTraceIsNotSentToAnOldCatalog(t *testing.T) {
	_, lines := authorizeSDKTree(t)
	for name, tc := range map[string]struct {
		sessions *sessionid.Resolver
		features []string
	}{
		"old catalog":    {sessions: sessionid.New()},
		"no session map": {features: []string{keiruntime.FeatureTraceRefV1}},
	} {
		t.Run(name, func(t *testing.T) {
			_, body := flushDecisions(t, lines, tc.sessions, tc.features...)
			for _, forbidden := range []string{`"trace"`, sdkRootRun, sdkChildRun} {
				if strings.Contains(body, forbidden) {
					t.Errorf("flush carries %s: %s", forbidden, body)
				}
			}
		})
	}
}

// TestSocketAuthorizeRejectsMalformedTrace: a trace that breaks the §1 wire
// rule or contradicts itself is a 400 naming the field, with no decision
// recorded. The response never echoes the value.
func TestSocketAuthorizeRejectsMalformedTrace(t *testing.T) {
	const marker = "fake-secret-marker"
	for name, tc := range map[string]struct{ trace, field string }{
		"empty":                       {`{}`, "agent_run_id"},
		"not a UUID":                  {`{"agent_run_id":"` + marker + `","linkage":"none"}`, "agent_run_id"},
		"UUIDv4":                      {`{"agent_run_id":"7b0c2a52-6d4e-4c1b-9a53-0e1b2c3d4e5f","linkage":"none"}`, "agent_run_id"},
		"uppercase":                   {`{"agent_run_id":"` + strings.ToUpper(sdkRootRun) + `","linkage":"none"}`, "agent_run_id"},
		"bad parent":                  {`{"agent_run_id":"` + sdkChildRun + `","parent_agent_run_id":"` + marker + `","linkage":"sdk"}`, "parent_agent_run_id"},
		"its own parent":              {`{"agent_run_id":"` + sdkChildRun + `","parent_agent_run_id":"` + sdkChildRun + `","linkage":"sdk"}`, "parent_agent_run_id"},
		"parent with linkage none":    {`{"agent_run_id":"` + sdkChildRun + `","parent_agent_run_id":"` + sdkRootRun + `","linkage":"none"}`, "linkage"},
		"linkage sdk with no parent":  {`{"agent_run_id":"` + sdkRootRun + `","linkage":"sdk"}`, "linkage"},
		"a linkage the SDK never has": {`{"agent_run_id":"` + sdkRootRun + `","linkage":"` + marker + `"}`, "linkage"},
		// Only the daemon names trace sessions.
		"caller names the session": {`{"trace_session_id":"` + sdkRootRun + `","agent_run_id":"` + sdkRootRun + `","linkage":"none"}`, "unknown fields"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, events := authorizeWithBody(t, `{"schema":"kei.authorize-request/v1","tool":"web_search","trace":`+tc.trace+`}`)
			if code != http.StatusBadRequest || !strings.Contains(out, "invalid_request") || !strings.Contains(out, tc.field) {
				t.Fatalf("status = %d body = %s, want 400 invalid_request naming %s", code, out, tc.field)
			}
			if len(events) != 0 || strings.Contains(out, marker) {
				t.Errorf("events = %d, body = %s; want none recorded and no echo", len(events), out)
			}
		})
	}
	t.Run("absent or null is accepted", func(t *testing.T) {
		for _, body := range []string{
			`{"schema":"kei.authorize-request/v1","tool":"web_search"}`,
			`{"schema":"kei.authorize-request/v1","tool":"web_search","trace":null}`,
		} {
			code, out, events := authorizeWithBody(t, body)
			if code != http.StatusOK || len(events) != 1 {
				t.Fatalf("status = %d events = %d body = %s", code, len(events), out)
			}
			if _, ok := events[0]["trace"]; ok {
				t.Errorf("an untraced request spooled trace: %v", events[0]["trace"])
			}
		}
	})
}

// TestCredentialReleaseRejectsMalformedTrace: credentials:release decodes the
// same request object, so it applies the same check.
func TestCredentialReleaseRejectsMalformedTrace(t *testing.T) {
	_, h := multiSessionPDP(t, &perSubjectI11{}, nil)
	id := createSession(t, h, "ext-alice")
	rec := sessionRequest(h, http.MethodPost, "/v1/credentials:release", id,
		`{"schema":"kei.credential-release-request/v1","connector":{"connector_id":"c","capability":"read"},"resource":"r","trace":{"agent_run_id":"nope","linkage":"none"}}`)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "agent_run_id") {
		t.Fatalf("release = %d %s, want 400 naming agent_run_id", rec.Code, rec.Body.String())
	}
}
