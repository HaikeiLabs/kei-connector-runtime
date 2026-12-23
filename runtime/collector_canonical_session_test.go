package runtime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
)

// ownerCatalog fakes a control plane that keeps one trace session per
// reporting session, not one per submitted ID as canonicalCatalog does:
//
//   - a harness session keeps the first ID it claims, and takes an ID from an
//     SDK session;
//   - an SDK session keeps the first ID it reported. Another ID it reports is
//     answered with that one, unless a harness session owns the other ID.
//
// With aliasesHarness it is an older control plane, which applies an answer
// given to an SDK session to a harness session's records too.
type ownerCatalog struct {
	t              *testing.T
	aliasesHarness bool
	failHarness    int // harness flushes left to refuse with 503

	harness map[string]string // harness session -> trace session
	owner   map[string]string // trace session -> harness session
	sdk     map[string]string // session_ref -> trace session
	alias   map[string]string
	root    map[string]string // trace session -> root run
	got     []ownerRecord     // stored records, as sent
}

type ownerRecord struct {
	HarnessSession string        `json:"harness_session_id"`
	SessionRef     string        `json:"session_ref"`
	Trace          *wireTraceRef `json:"trace"`
	stored         string        // the trace session the record ends in
}

func newOwnerCatalog(t *testing.T) *ownerCatalog {
	return &ownerCatalog{t: t, harness: map[string]string{}, owner: map[string]string{},
		sdk: map[string]string{}, alias: map[string]string{}, root: map[string]string{}}
}

func (c *ownerCatalog) session(rec ownerRecord) string {
	id := rec.Trace.TraceSessionID
	if rec.HarnessSession == "" {
		first, ok := c.sdk[rec.SessionRef]
		if !ok {
			c.sdk[rec.SessionRef], first = id, id
		}
		if c.owner[id] != "" {
			return id
		}
		if first != id {
			c.alias[id] = first
		}
		return first
	}
	if own, ok := c.harness[rec.HarnessSession]; ok {
		return own
	}
	if a, ok := c.alias[id]; ok && c.aliasesHarness {
		id = a
	}
	if c.owner[id] == "" {
		c.owner[id], c.harness[rec.HarnessSession] = rec.HarnessSession, id
	}
	return id // owned by another harness session: filed under it
}

func (c *ownerCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var env struct {
		Records []ownerRecord `json:"records"`
	}
	if r.URL.Path != auditFlushPath || json.Unmarshal(body, &env) != nil {
		http.Error(w, "unexpected request", http.StatusBadRequest)
		return
	}
	if c.failHarness > 0 && env.Records[0].HarnessSession != "" {
		c.failHarness--
		http.Error(w, "try again", http.StatusServiceUnavailable)
		return
	}
	sessions, runs := []canonicalPair{}, []canonicalPair{}
	for _, rec := range env.Records {
		rec.stored = c.session(rec)
		if rec.stored != rec.Trace.TraceSessionID {
			sessions = append(sessions, canonicalPair{rec.Trace.TraceSessionID, rec.stored})
		}
		if c.root[rec.stored] == "" {
			c.root[rec.stored] = rec.Trace.AgentRunID
		}
		if root := c.root[rec.stored]; root != rec.Trace.AgentRunID {
			runs = append(runs, canonicalPair{rec.Trace.AgentRunID, root})
		}
		c.got = append(c.got, rec)
	}
	n := len(env.Records)
	_ = json.NewEncoder(w).Encode(map[string]any{"upserted": n, "received": n, "skipped": 0,
		"canonical_sessions": sessions, "canonical_runs": runs})
}

// last is the newest stored record of a harness session, or of the SDK
// session when harness is "".
func (c *ownerCatalog) last(harness string) ownerRecord {
	c.t.Helper()
	for i := len(c.got) - 1; i >= 0; i-- {
		if c.got[i].HarnessSession == harness {
			return c.got[i]
		}
	}
	c.t.Fatalf("no record of session %q was stored", harness)
	return ownerRecord{}
}

// stateDir is one runtime state directory: a spool, a session map and the
// collector that ships it.
type stateDir struct {
	t        *testing.T
	url      string
	dir      string
	sessions *sessionid.Resolver
	c        *Collector
}

func newStateDir(t *testing.T, url string) *stateDir {
	d := &stateDir{t: t, url: url, dir: t.TempDir()}
	d.start()
	return d
}

func (d *stateDir) start() {
	d.t.Helper()
	sessions, err := sessionid.Open(d.dir, time.Hour, time.Now)
	if err != nil {
		d.t.Fatal(err)
	}
	d.t.Cleanup(func() { _ = sessions.Close() })
	cfg := fakeCollectorConfig{token: "tok", controlPlane: d.url}
	path := d.spool()
	d.sessions = sessions
	d.c = NewCollector(path, NewABACFlushClientFromConfig(cfg, time.Second), 100)
	d.c.HarnessAuditClient = NewHarnessAuditFlushClientFromConfig(cfg, time.Second)
	var features CatalogFeatures
	features.Set([]string{FeatureTraceRefV1, FeatureSubagentFieldsV1})
	d.c.EnableTraceStamping(NewTraceStamper(sessions, &features))
}

func (d *stateDir) spool() string { return filepath.Join(d.dir, "audit", "harness-tool.jsonl") }

func (d *stateDir) restart() {
	d.t.Helper()
	if err := d.sessions.Close(); err != nil {
		d.t.Fatal(err)
	}
	d.start()
}

// record spools one record: a harness session's hook record, or an SDK
// decision when harness is "". All of them carry the token ks_shared.
func (d *stateDir) record(harness string) {
	d.t.Helper()
	class, line := EventClassDecision, traceDecisionShare
	if harness != "" {
		class, line = EventClassHarnessTool, strings.Replace(traceHarnessClaude, "sess-claude-1", harness, 1)
	}
	if err := NewPrivateAuditSpool(d.spool(), 0).Append(class, []byte(line)); err != nil {
		d.t.Fatal(err)
	}
}

// ship spools a record per name and flushes them in one collector run.
func (d *stateDir) ship(names ...string) error {
	d.t.Helper()
	for _, n := range names {
		d.record(n)
	}
	_, err := d.c.Run(context.Background())
	return err
}

func (d *stateDir) mustShip(names ...string) {
	d.t.Helper()
	if err := d.ship(names...); err != nil {
		d.t.Fatalf("collector run: %v", err)
	}
}

const sdk = "" // an SDK decision, which names no harness session

// Two state directories hold a harness session each, and an SDK session
// shares its token with both. The control plane answers the second
// directory's SDK decision with the first directory's trace. That answer is
// not about the second harness session: when its first hook record has to be
// sent again, the record still carries the ID and run it was given.
func TestSDKAnswerDoesNotMoveAHarnessSession(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restart bool
	}{{"retry", false}, {"restart, then retry", true}} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := newOwnerCatalog(t)
			server := httptest.NewServer(catalog)
			t.Cleanup(server.Close)
			a, b := newStateDir(t, server.URL), newStateDir(t, server.URL)
			a.mustShip("first", sdk) // one trace: the SDK runs inside "first"

			catalog.failHarness = 1
			if err := b.ship("second", sdk); err == nil {
				t.Fatal("the failed flush was not reported")
			}
			stamped := catalog.last(sdk).Trace
			if tc.restart {
				b.restart()
			}
			b.mustShip()

			got := catalog.last("second")
			if *got.Trace != *stamped {
				t.Errorf("resent record carries %+v, want the IDs it was first stamped with, %+v", *got.Trace, *stamped)
			}
			if got.stored == catalog.last("first").stored {
				t.Errorf("both harness sessions are filed under %s", got.stored)
			}
			// The token stays with the harness session, as it did before.
			b.mustShip(sdk, "second")
			if id := catalog.last(sdk).Trace.TraceSessionID; id != stamped.TraceSessionID {
				t.Errorf("SDK decision carries %s, want the harness session's %s", id, stamped.TraceSessionID)
			}
			if id := catalog.last("second").stored; id != stamped.TraceSessionID {
				t.Errorf("second harness session moved to %s", id)
			}
		})
	}
}

// A harness session whose state was lost still gets its kept ID and root run
// back: from the answer to its own record, also when an SDK decision with the
// same token is answered first and the harness flush fails once.
func TestLostStateHarnessSessionAdoptsItsOwnAnswer(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names []string
		fail  int
		older bool
	}{
		{"harness only", []string{"first"}, 0, false},
		{"harness and SDK", []string{"first", sdk}, 0, false},
		{"harness and SDK, one failed flush", []string{"first", sdk}, 1, false},
		{"SDK before harness", []string{sdk, "first"}, 1, false},
		{"older control plane", []string{"first", sdk}, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog := newOwnerCatalog(t)
			catalog.aliasesHarness = tc.older
			server := httptest.NewServer(catalog)
			t.Cleanup(server.Close)
			newStateDir(t, server.URL).mustShip("first", sdk)
			kept := *catalog.last("first").Trace

			lost := newStateDir(t, server.URL) // the same sessions, no state
			catalog.failHarness = tc.fail
			if err := lost.ship(tc.names...); (err != nil) != (tc.fail > 0) {
				t.Fatalf("collector run: %v", err)
			}
			lost.mustShip()
			lost.mustShip("first", sdk)
			lost.restart()
			lost.mustShip("first", sdk)
			for _, who := range []string{"first", sdk} {
				if got := *catalog.last(who).Trace; got != kept {
					t.Errorf("session %q carries %+v after the answer, want %+v", who, got, kept)
				}
			}
		})
	}
}
