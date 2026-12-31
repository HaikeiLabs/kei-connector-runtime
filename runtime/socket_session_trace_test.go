package runtime_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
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

// TestSessionGetWaitsForTheFirstAnswer: right after the start only the control
// plane's first answer can say where a spawned harness belongs. GET /v1/session
// waits for the request that is under way, but never for long and never for a
// control plane that is down.
func TestSessionGetWaitsForTheFirstAnswer(t *testing.T) {
	const installation = "inst-fixture-0001"
	named := []string{keiruntime.FeatureSpawnedRunsV1}
	for _, tc := range []struct {
		name     string
		answerIn time.Duration // when the request under way finishes; 0 is before the GET
		features []string      // of the answer
		fails    bool
		known    bool          // a heartbeat has named the features
		leavesIn time.Duration // when the caller goes away; 0 is never
		want     bool
		wantIn   time.Duration
	}{
		{name: "answered before", features: named, want: true},
		{name: "answered soon", answerIn: time.Second, features: named, want: true, wantIn: time.Second},
		{name: "answered soon, without the feature", answerIn: time.Second, wantIn: time.Second},
		{name: "answered too late", answerIn: 5 * time.Second, features: named, wantIn: 2 * time.Second},
		{name: "refused before", fails: true},
		{name: "refused before, features known", fails: true, known: true},
		{name: "refused soon", answerIn: time.Second, fails: true, wantIn: time.Second},
		{name: "the caller goes away", answerIn: 5 * time.Second, features: named, leavesIn: time.Second, wantIn: time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := keiruntime.NewLocalPDP(connectorruntime.Config{RuntimeStateDir: t.TempDir()}, nil)
			t.Cleanup(l.Close)
			// The identity from disk is known and must not be used.
			l.SetIdentity(&keiruntime.Identity{ID: "inst-from-disk", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001")})
			l.SetFirstPartyTraceResolver(sessionid.New())
			h := sessionHandler(t, l)
			id, err := l.Sessions.Create(pdp.Subject{UserID: "u-alice", Status: pdp.StatusLinked, Source: "discord"})
			if err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				var features keiruntime.CatalogFeatures
				if tc.known {
					features.Set(named)
				}
				answers := keiruntime.NewIdentityAnswers()
				l.SetCatalogFeatures(&features)
				l.SetIdentityAnswers(answers)
				ask := answers.Record(features.UpdateFrom(func(context.Context) (*keiruntime.Identity, error) {
					time.Sleep(tc.answerIn)
					if tc.fails {
						return nil, errors.New("control plane is down")
					}
					return &keiruntime.Identity{ID: installation, ContractFeatures: tc.features}, nil
				}))
				go func() { _, _ = ask(context.Background()) }()
				if tc.answerIn == 0 {
					synctest.Wait()
				}

				ctx, leave := context.WithCancel(context.Background())
				defer leave()
				if tc.leavesIn > 0 {
					time.AfterFunc(tc.leavesIn, leave)
				}
				get := func() (body string, took time.Duration) {
					req := httptest.NewRequest(http.MethodGet, "/v1/session", nil).WithContext(ctx)
					req.Header.Set("X-Kei-Session", id)
					rec, start := httptest.NewRecorder(), time.Now()
					h.ServeHTTP(rec, req)
					if rec.Code != http.StatusOK {
						t.Fatalf("GET /v1/session = %d %s", rec.Code, rec.Body.String())
					}
					return rec.Body.String(), time.Since(start)
				}
				body, took := get()
				if got := strings.Contains(body, `"trace":{"installation_id":"`+installation+`"`); got != tc.want || strings.Contains(body, `"trace"`) != tc.want {
					t.Errorf("trace of this installation: %v, want %v: %s", got, tc.want, body)
				}
				if took != tc.wantIn {
					t.Errorf("GET took %s, want %s", took, tc.wantIn)
				}
				time.Sleep(tc.answerIn) // the request has finished
				synctest.Wait()
				if _, took := get(); took != 0 {
					t.Errorf("a GET after the first request took %s, want no wait", took)
				}
			})
		})
	}
}
