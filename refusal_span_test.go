package connectorruntime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

const callerSpan = "span-of-the-call"

// spanRig is a daemon that can restart on its state directory and whose
// session clock can be moved.
type spanRig struct {
	t      *testing.T
	cfg    Config
	client *http.Client
	stop   func()
	ahead  *atomic.Int64 // how far the current daemon's clock is ahead
}

func newSpanRig(t *testing.T) *spanRig {
	t.Helper()
	srv := httptest.NewServer(releaseServeI11{})
	t.Cleanup(srv.Close)
	r := &spanRig{t: t, cfg: identityServeConfig(t, srv.URL)}
	store, err := policybundle.OpenStore(r.cfg.RuntimeStateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(releaseServeBundle(t), "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	r.start()
	return r
}

func (r *spanRig) start() {
	r.t.Helper()
	local, err := newServeLocalPDP(r.cfg, serveSeams{})
	if err != nil {
		r.t.Fatal(err)
	}
	ahead := new(atomic.Int64)
	local.Sessions.SetNow(func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) })
	local.Sessions.SetIdleTTL(30 * time.Minute)
	ws := "ws-fixture-0001"
	local.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &ws, AgentID: "agent-fixture-0001"})
	_, handler := newServeHandlers(r.cfg, local)
	r.client, _ = serveSocketForTest(r.t, handler)
	r.ahead = ahead
	var stopped atomic.Bool
	r.stop = func() {
		if stopped.CompareAndSwap(false, true) {
			local.Close()
		}
	}
	r.t.Cleanup(r.stop)
}

func (r *spanRig) open() string {
	r.t.Helper()
	id, _ := startServeNamedSession(r.t, r.client, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-alice"}`)
	return id
}

// call sends the same call, span included, in session, as an SDK's second try
// does.
func (r *spanRig) call(route, session, capability string) string {
	r.t.Helper()
	schema := map[string]string{"/v1/authorize": "kei.authorize-request/v1", "/v1/credentials:release": "kei.credential-release-request/v1"}[route]
	return socketDoSession(r.t, r.client, http.MethodPost, route, session,
		`{"schema":"`+schema+`","tool":"github.get_issue","connector":{"connector_id":"conn-github-0001","capability":"`+capability+`"},"resource":"repos/owner/name","span_id":"`+callerSpan+`","parent_span":"parent-1"}`).dump
}

type spanRecord struct {
	SpanID     string `json:"span_id"`
	ParentSpan string `json:"parent_span"`
	SessionID  string `json:"session_id"`
	Decision   string `json:"decision"`
	ReasonCode string `json:"reason_code"`
}

// records stops the daemon and returns the decision records in queue order.
func (r *spanRig) records() []spanRecord {
	r.t.Helper()
	r.stop()
	var out []spanRecord
	for _, line := range strings.Split(readSpool(r.t, r.cfg.AuditPath), "\n") {
		var rec spanRecord
		if json.Unmarshal([]byte(line), &rec) == nil && rec.Decision != "" {
			out = append(out, rec)
		}
	}
	return out
}

// lostSessions are the ways a caller's session can be gone.
var lostSessions = map[string]func(r *spanRig, session string){
	"restart": func(r *spanRig, _ string) { r.stop(); r.start() },
	"ended": func(r *spanRig, session string) {
		socketDoSession(r.t, r.client, http.MethodDelete, "/v1/session", session, "")
	},
	"30 minutes idle": func(r *spanRig, _ string) { r.ahead.Add(int64(30 * time.Minute)) },
	"8 hours old":     func(r *spanRig, _ string) { r.ahead.Add(int64(8 * time.Hour)) },
}

func isSessionRefusal(rec spanRecord) bool {
	return rec.Decision == "deny" && (rec.ReasonCode == "session_not_found" || rec.ReasonCode == "session_revalidation_required")
}

func checkRefusal(t *testing.T, rec spanRecord, session string) {
	t.Helper()
	if !isSessionRefusal(rec) {
		t.Errorf("record = %+v, want the session refusal", rec)
	}
	if rec.SpanID == callerSpan || uuid.Validate(rec.SpanID) != nil {
		t.Errorf("the refusal has span %q, want a new one", rec.SpanID)
	}
	if rec.SessionID != session || rec.ParentSpan != "parent-1" {
		t.Errorf("the refusal lost its context: %+v", rec)
	}
}

// Each recorded decision has its own span ID: a refusal because the session is
// gone gets a new one, and the call's own decision, allow or deny, keeps the
// caller's, whichever comes first.
func TestSessionRefusalHasItsOwnSpan(t *testing.T) {
	for _, route := range []string{"/v1/authorize", "/v1/credentials:release"} {
		for _, target := range []struct{ capability, decision string }{{"issue.get", "allow"}, {"issue.delete", "deny"}} {
			for lost, lose := range lostSessions {
				name := strings.TrimPrefix(route, "/v1/") + "/" + target.decision + "/" + lost
				t.Run(name+"/refusal first", func(t *testing.T) {
					r := newSpanRig(t)
					first := r.open()
					lose(r, first)
					r.call(route, first, target.capability)
					r.call(route, r.open(), target.capability)
					recs := r.records()
					if len(recs) != 2 {
						t.Fatalf("records = %+v, want 2", recs)
					}
					checkRefusal(t, recs[0], first)
					if recs[1].SpanID != callerSpan || recs[1].Decision != target.decision || isSessionRefusal(recs[1]) {
						t.Errorf("the call's record = %+v, want %s with the caller's span", recs[1], target.decision)
					}
				})
				t.Run(name+"/refusal last", func(t *testing.T) {
					r := newSpanRig(t)
					first := r.open()
					r.call(route, first, target.capability)
					lose(r, first)
					r.call(route, first, target.capability)
					recs := r.records()
					if len(recs) != 2 {
						t.Fatalf("records = %+v, want 2", recs)
					}
					if recs[0].SpanID != callerSpan || recs[0].Decision != target.decision || isSessionRefusal(recs[0]) {
						t.Errorf("the call's record = %+v, want %s with the caller's span", recs[0], target.decision)
					}
					checkRefusal(t, recs[1], first)
				})
			}
		}
	}
}

// A refusal that is never tried again is still recorded, and two refusals of
// one call are two records.
func TestSessionRefusalNeverTriedAgain(t *testing.T) {
	for _, route := range []string{"/v1/authorize", "/v1/credentials:release"} {
		for lost, lose := range lostSessions {
			t.Run(strings.TrimPrefix(route, "/v1/")+"/"+lost, func(t *testing.T) {
				r := newSpanRig(t)
				session := r.open()
				lose(r, session)
				r.call(route, session, "issue.get")
				r.call(route, session, "issue.get")
				recs := r.records()
				if len(recs) != 2 {
					t.Fatalf("records = %+v, want 2", recs)
				}
				checkRefusal(t, recs[0], session)
				checkRefusal(t, recs[1], session)
				if recs[0].SpanID == recs[1].SpanID {
					t.Error("two refusals share a span")
				}
			})
		}
	}
}
