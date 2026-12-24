package runtime_test

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// TestSessionGetReturnsTrace covers eng-spec spawned-harness-subagent §4: an
// SDK asks GET /v1/session just before it spawns a harness, and the response
// carries the session's trace position — this installation and the trace
// session the daemon's session map holds (minted the first time the session
// asks). The object stays out when the catalog does not advertise
// spawned_runs_v1 and when there is no session map to resolve with.
func TestSessionGetReturnsTrace(t *testing.T) {
	l, h := multiSessionPDP(t, &perSubjectI11{}, nil)
	sessions := sessionid.New()
	l.SetFirstPartyTraceResolver(sessions)
	features := &keiruntime.CatalogFeatures{}
	features.Set([]string{keiruntime.FeatureSpawnedRunsV1})
	l.SetCatalogFeatures(features)
	id := createSession(t, h, "ext-alice")

	getTrace := func() (installation, traceSession string) {
		t.Helper()
		get := sessionRequest(h, http.MethodGet, "/v1/session", id, "")
		if get.Code != http.StatusOK {
			t.Fatalf("GET /v1/session = %d %s", get.Code, get.Body.String())
		}
		var resp struct {
			Trace *struct {
				InstallationID string `json:"installation_id"`
				TraceSessionID string `json:"trace_session_id"`
			} `json:"trace"`
		}
		if err := json.Unmarshal(get.Body.Bytes(), &resp); err != nil {
			t.Fatalf("GET /v1/session body: %v", err)
		}
		if resp.Trace == nil {
			t.Fatalf("GET /v1/session returned no trace object: %s", get.Body.String())
		}
		return resp.Trace.InstallationID, resp.Trace.TraceSessionID
	}

	installation, traceSession := getTrace()
	if installation != "inst-fixture-0001" {
		t.Errorf("trace.installation_id = %q, want the daemon's installation", installation)
	}
	if _, err := uuid.Parse(traceSession); err != nil {
		t.Errorf("trace.trace_session_id = %q, want a UUIDv7", traceSession)
	}
	sess, ok := sessions.Lookup(sessionid.Request{KSToken: id})
	if !ok {
		t.Fatalf("the session map holds no trace session for %q", id)
	}
	if traceSession != sess.TraceSessionID.String() {
		t.Errorf("trace.trace_session_id = %q, want the daemon's %s", traceSession, sess.TraceSessionID)
	}
	// A second GET resolves to the same trace session, never a new one.
	if _, again := getTrace(); again != traceSession {
		t.Errorf("second GET trace.trace_session_id = %q, want the first %q", again, traceSession)
	}
}

// TestSessionGetTraceGates: the trace object is optional metadata for an SDK
// that is about to spawn a harness. Without the session map there is nothing
// to resolve, and a catalog without spawned_runs_v1 cannot accept the records
// a spawned harness would flush, so the object stays out in both cases.
func TestSessionGetTraceGates(t *testing.T) {
	hasTraceKey := func(t *testing.T, body []byte) bool {
		t.Helper()
		var resp map[string]json.RawMessage
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatalf("GET /v1/session body: %v", err)
		}
		_, ok := resp["trace"]
		return ok
	}

	t.Run("catalog without spawned_runs_v1", func(t *testing.T) {
		l, h := multiSessionPDP(t, &perSubjectI11{}, nil)
		l.SetFirstPartyTraceResolver(sessionid.New())
		id := createSession(t, h, "ext-alice")
		get := sessionRequest(h, http.MethodGet, "/v1/session", id, "")
		if get.Code != http.StatusOK {
			t.Fatalf("GET = %d %s", get.Code, get.Body.String())
		}
		if hasTraceKey(t, get.Body.Bytes()) {
			t.Errorf("GET /v1/session returned a trace object without spawned_runs_v1: %s", get.Body.String())
		}
	})

	t.Run("no session map", func(t *testing.T) {
		l, h := multiSessionPDP(t, &perSubjectI11{}, nil)
		features := &keiruntime.CatalogFeatures{}
		features.Set([]string{keiruntime.FeatureSpawnedRunsV1})
		l.SetCatalogFeatures(features)
		id := createSession(t, h, "ext-alice")
		get := sessionRequest(h, http.MethodGet, "/v1/session", id, "")
		if get.Code != http.StatusOK {
			t.Fatalf("GET = %d %s", get.Code, get.Body.String())
		}
		if hasTraceKey(t, get.Body.Bytes()) {
			t.Errorf("GET /v1/session returned a trace object without a session map: %s", get.Body.String())
		}
	})
}
