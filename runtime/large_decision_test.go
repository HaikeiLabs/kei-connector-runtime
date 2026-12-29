package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// decisionCatalog is the control plane's audit:flush route for decisions, with
// its limit of 1 MiB per body.
type decisionCatalog struct {
	requests int
	arrived  []string       // span IDs in the order they were stored
	lines    int            // lifecycle records that arrived
	answers  map[int]int    // the status for the nth request
	refuse   map[string]int // the status for a request with this span ID
}

func (c *decisionCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.requests++
	refuse := func(status int) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"status":"REFUSED","message":"request refused"}}`)
	}
	if status := c.answers[c.requests]; status != 0 {
		refuse(status)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, catalogBodyLimit))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge)
		return
	}
	var req struct {
		Records []struct {
			SpanID string `json:"span_id"`
		} `json:"records"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		refuse(http.StatusBadRequest)
		return
	}
	if strings.Contains(r.URL.Path, "lifecycle") {
		c.lines += len(req.Records)
	} else {
		for _, rec := range req.Records {
			if status := c.refuse[rec.SpanID]; status != 0 {
				refuse(status)
				return
			}
		}
		for _, rec := range req.Records {
			if !slices.Contains(c.arrived, rec.SpanID) {
				c.arrived = append(c.arrived, rec.SpanID)
			}
		}
	}
	_, _ = fmt.Fprintf(w, `{"upserted":%d,"received":%d,"skipped":0}`, len(req.Records), len(req.Records))
}

func newDecisionQueue(t *testing.T) (*largeQueue, *decisionCatalog) {
	catalog := &decisionCatalog{answers: map[int]int{}, refuse: map[string]int{}}
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	return &largeQueue{t: t, path: HarnessAuditPath(t.TempDir()), logs: &syncLog{},
		cfg: fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}}, catalog
}

// decide queues a decision with a reason of n characters.
func (q *largeQueue) decide(id string, n int) {
	q.t.Helper()
	q.append(EventClassDecision, fmt.Sprintf(`{"event_class":"decision","session_id":"ks_secret","span_id":%q,"invoked_at":"2026-10-30T10:00:00Z","invoking_subject":"user:u1","agent_id":"agent-1","framework":"claude","tool_name":"web_search","tool_args_digest":"hmac-sha256:abc","decision":"deny","policy_reason":%q}`,
		id, strings.Repeat("r", n)))
}

func (q *largeQueue) sendDecisions(batch int) error {
	c := NewCollector(q.path, NewABACFlushClientFromConfig(q.cfg, 10*time.Second), batch)
	c.LifecycleClient = NewLifecycleFlushClientFromConfig(q.cfg, 10*time.Second)
	c.logger = slog.New(slog.NewJSONHandler(q.logs, nil))
	_, err := c.Run(context.Background())
	return err
}

// keptDecisions returns the decisions kept on disk, by span ID.
func (q *largeQueue) keptDecisions() map[string][]keptLine {
	out := map[string][]keptLine{}
	for _, lines := range q.kept() {
		for _, l := range lines {
			id := fmt.Sprint(l.Record["span_id"])
			out[id] = append(out[id], l)
		}
	}
	return out
}

// TestLargeDecisionIsKept: a decision that is too large for a request stays on
// disk, whole. The others arrive in order, and it is counted and logged once.
func TestLargeDecisionIsKept(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	var want []string
	for i := range 10 {
		id := fmt.Sprintf("d%d", i)
		if i == 4 {
			q.decide("large", 2<<20)
		}
		q.decide(id, 10)
		want = append(want, id)
	}
	q.append(EventClassLifecycle, `{"event_class":"lifecycle","kind":"session.start"}`)
	for range 2 { // the second run has nothing left to do
		if err := q.sendDecisions(100); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(catalog.arrived, want) || catalog.lines != 1 {
		t.Errorf("arrived %v and %d lifecycle records, want %v and 1", catalog.arrived, catalog.lines, want)
	}
	q.wantEmpty()
	kept := q.keptDecisions()
	if len(kept) != 1 || len(kept["large"]) != 1 || kept["large"][0].Reason != unsentTooLarge {
		t.Fatalf("kept %d decisions, large %v; want large once as %s", len(kept), reasons(kept["large"]), unsentTooLarge)
	}
	rec := kept["large"][0].Record
	for field, value := range map[string]string{"invoking_subject": "user:u1", "agent_id": "agent-1", "tool_name": "web_search",
		"invoked_at": "2026-10-30T10:00:00Z", "decision": "deny", "tool_args_digest": "hmac-sha256:abc", "policy_reason": strings.Repeat("r", 2<<20)} {
		if rec[field] != value {
			t.Errorf("kept %s = %.40v", field, rec[field])
		}
	}
	if _, ok := rec["session_id"]; ok {
		t.Error("the session token stays on disk")
	}
	if got := q.counted(); len(got) != 1 || got[unsentTooLarge] != 1 {
		t.Errorf("counted %v", got)
	}
	st, err := readCollectorState(q.path + ".state")
	if err != nil || len(st.DecisionQuarantined) != 0 {
		t.Errorf("counted as dropped too: %v, err %v", st.DecisionQuarantined, err)
	}
	warnings := q.logs.lines(`"level":"WARN"`)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "status 413") || strings.Contains(warnings[0], "rrrr") {
		t.Errorf("%d warnings, want one with the answer and no contents: %.300q", len(warnings), warnings)
	}
}

// TestLargeDecisionOfAnApplication: a line in an application's own format is
// kept as the decision that would have been sent, so without its arguments.
func TestLargeDecisionOfAnApplication(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.append(EventClassDecision, fmt.Sprintf(`{"timestamp":"2026-10-30T10:00:00Z","user_id":"u1","tool_name":"search","args":{"q":"private"},"decision":{"action":"deny","reason":%q}}`, strings.Repeat("r", 2<<20)))
	q.decide("after", 10)
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(catalog.arrived, []string{"after"}) {
		t.Errorf("arrived %v", catalog.arrived)
	}
	kept := q.keptDecisions()
	if len(kept) != 1 {
		t.Fatalf("kept %d decisions, want 1", len(kept))
	}
	for _, lines := range kept {
		rec := lines[0].Record
		if rec["invoking_subject"] != "u1" || rec["decision"] != "deny" || rec["tool_args_digest"] == nil || rec["args"] != nil {
			t.Errorf("kept %.300v", rec)
		}
	}
}

// TestLargeDecisionAndAnOutage: when the control plane fails after the large
// decision was found, everything is sent again, and it is kept once.
func TestLargeDecisionAndAnOutage(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.decide("large", 2<<20)
	q.decide("after", 10)
	catalog.answers[3] = http.StatusServiceUnavailable // both, large, after
	if err := q.sendDecisions(100); err == nil {
		t.Fatal("the outage was not reported")
	}
	if kept := q.keptDecisions(); len(kept) != 0 {
		t.Errorf("kept %d decisions while the queue still has them", len(kept))
	}
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	if kept := q.keptDecisions(); len(kept["large"]) != 1 || !slices.Equal(catalog.arrived, []string{"after"}) {
		t.Errorf("kept %d times, arrived %v", len(kept["large"]), catalog.arrived)
	}
	if got := q.counted(); got[unsentTooLarge] != 1 {
		t.Errorf("counted %v", got)
	}
}

// TestLargeDecisionOnAFullDisk: a decision that cannot be kept stays queued.
func TestLargeDecisionOnAFullDisk(t *testing.T) {
	q, _ := newDecisionQueue(t)
	q.decide("large", 2<<20)
	write := writeUnsent
	writeUnsent = func(*os.File, []byte) error { return errors.New("no space left on device") }
	t.Cleanup(func() { writeUnsent = write })
	if err := q.sendDecisions(100); err == nil {
		t.Fatal("the full disk was not reported")
	}
	if segs, err := NewAuditSpool(q.path, 0).segments(); err != nil || len(segs) != 1 {
		t.Errorf("%d segments left, err %v; want the queue as it was", len(segs), err)
	}
}

// TestRefusedDecisionIsNotCalledTooLarge: only a 413 is about size.
func TestRefusedDecisionIsNotCalledTooLarge(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.decide("refused", 10)
	q.decide("after", 10)
	catalog.refuse["refused"] = http.StatusBadRequest
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	if got := q.counted(); len(got) != 0 || !slices.Equal(catalog.arrived, []string{"after"}) {
		t.Errorf("counted %v as unsent, arrived %v", got, catalog.arrived)
	}
}
