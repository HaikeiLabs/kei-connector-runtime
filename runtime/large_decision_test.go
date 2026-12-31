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
// its limits of 1 MiB per body and 100 records.
type decisionCatalog struct {
	limit    int64 // body limit, when a proxy in front has a lower one
	statuses []int
	stored   map[string]map[string]any // by span ID
	sizes    []int                     // of the bodies that arrived
	requests int
	arrived  []string       // span IDs in the order they were stored
	lines    int            // lifecycle records that arrived
	answers  map[int]int    // the status for the nth request
	refuse   map[string]int // the status for a request with this span ID
}

func (c *decisionCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.requests++
	refuse := func(status int) {
		c.statuses = append(c.statuses, status)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":{"status":"REFUSED","message":"request refused"}}`)
	}
	if status := c.answers[c.requests]; status != 0 {
		refuse(status)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, c.limit))
	if err != nil {
		refuse(http.StatusRequestEntityTooLarge)
		return
	}
	var req struct {
		Records []map[string]any `json:"records"`
	}
	if err := json.Unmarshal(body, &req); err != nil || len(req.Records) > 100 {
		refuse(http.StatusBadRequest)
		return
	}
	c.sizes = append(c.sizes, len(body))
	if strings.Contains(r.URL.Path, "lifecycle") {
		c.lines += len(req.Records)
	} else {
		for _, rec := range req.Records {
			if status := c.refuse[fmt.Sprint(rec["span_id"])]; status != 0 {
				refuse(status)
				return
			}
		}
		for _, rec := range req.Records {
			id := fmt.Sprint(rec["span_id"])
			if c.stored[id] == nil {
				c.arrived = append(c.arrived, id)
			}
			c.stored[id] = rec
		}
	}
	_, _ = fmt.Fprintf(w, `{"upserted":%d,"received":%d,"skipped":0}`, len(req.Records), len(req.Records))
}

func newDecisionQueue(t *testing.T) (*largeQueue, *decisionCatalog) {
	catalog := &decisionCatalog{limit: catalogBodyLimit, stored: map[string]map[string]any{}, answers: map[int]int{}, refuse: map[string]int{}}
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	return &largeQueue{t: t, path: HarnessAuditPath(t.TempDir()), logs: &syncLog{},
		cfg: fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}}, catalog
}

// decide queues a decision with a reason of n characters.
func (q *largeQueue) decide(id string, n int) {
	q.t.Helper()
	q.decideShell(id, 0, n)
}

// decideShell queues a decision about a shell command, with a ciphertext and a
// reason of so many characters.
func (q *largeQueue) decideShell(id string, ciphertext, reason int) {
	q.t.Helper()
	cipher := ""
	if ciphertext > 0 {
		cipher = `"args_ciphertext":"` + strings.Repeat("QUFB", ciphertext/4) + `","recipient_key_ids":["rk-1"],`
	}
	q.append(EventClassDecision, fmt.Sprintf(`{"event_class":"decision","session_id":"ks_secret","span_id":%q,"invoked_at":"2026-10-30T10:00:00Z","invoking_subject":"user:u1","agent_id":"agent-1","framework":"claude","tool_name":"web_search",%s"tool_args_digest":"hmac-sha256:abc","decision":"deny","policy_reason":%q}`,
		id, cipher, strings.Repeat("r", reason)))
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
	if warnings := q.logs.lines(`"level":"WARN"`); len(warnings) != 1 || strings.Contains(warnings[0], "rrrr") {
		t.Errorf("%d warnings, want one without contents: %.300q", len(warnings), warnings)
	}
	if slices.Contains(catalog.statuses, http.StatusRequestEntityTooLarge) {
		t.Error("a request was over the limit")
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
	catalog.answers[1] = http.StatusServiceUnavailable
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

// wantWithout checks that a decision arrived without its ciphertext and is kept
// with it, once.
func (q *largeQueue) wantWithout(catalog *decisionCatalog, id string, ciphertext int) {
	q.t.Helper()
	sent := catalog.stored[id]
	if sent == nil {
		q.t.Fatalf("%s did not arrive", id)
	}
	for _, field := range []string{"args_ciphertext", "recipient_key_ids"} {
		if _, ok := sent[field]; ok {
			q.t.Errorf("%s was sent with %s", id, field)
		}
	}
	for field, value := range map[string]string{"invoking_subject": "user:u1", "agent_id": "agent-1", "tool_name": "web_search",
		"invoked_at": "2026-10-30T10:00:00Z", "decision": "deny", "tool_args_digest": "hmac-sha256:abc"} {
		if sent[field] != value {
			q.t.Errorf("%s was sent with %s = %.40v", id, field, sent[field])
		}
	}
	kept := q.keptDecisions()[id]
	if len(kept) != 1 || kept[0].Reason != unsentCiphertext {
		q.t.Fatalf("%s kept as %v, want once as %s", id, reasons(kept), unsentCiphertext)
	}
	if text, _ := kept[0].Record["args_ciphertext"].(string); len(text) != ciphertext || kept[0].Record["recipient_key_ids"] == nil {
		q.t.Errorf("%s kept with %d characters of ciphertext, want %d and its keys", id, len(text), ciphertext)
	}
	if _, ok := kept[0].Record["session_id"]; ok {
		q.t.Error("the session token stays on disk")
	}
}

// TestLargeDecisionGoesWithoutItsCiphertext: a decision that is too large only
// because of its ciphertext arrives without it, in order. No request is over
// the limit, and the small ones keep their ciphertext.
func TestLargeDecisionGoesWithoutItsCiphertext(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.decideShell("before", 100, 10)
	q.decideShell("large", 1200<<10, 10)
	q.decideShell("after", 100, 10)
	for range 2 {
		if err := q.sendDecisions(100); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(catalog.arrived, []string{"before", "large", "after"}) || !slices.Equal(catalog.statuses, nil) || catalog.requests != 1 {
		t.Errorf("arrived %v in %d requests, refused with %v", catalog.arrived, catalog.requests, catalog.statuses)
	}
	q.wantEmpty()
	q.wantWithout(catalog, "large", 1200<<10)
	if catalog.stored["before"]["args_ciphertext"] == nil || catalog.stored["after"]["recipient_key_ids"] == nil {
		t.Error("a small decision lost its ciphertext")
	}
	if got := q.counted(); len(got) != 1 || got[unsentCiphertext] != 1 {
		t.Errorf("counted %v", got)
	}
	if warnings := q.logs.lines(`"level":"WARN"`); len(warnings) != 1 || strings.Contains(warnings[0], "QUFB") {
		t.Errorf("%d warnings, want one without contents: %.300q", len(warnings), warnings)
	}
}

// TestLargeDecisionBehindALowerLimit: the answer 413 takes the same two steps,
// first without the ciphertext, and then the decision stays on disk.
func TestLargeDecisionBehindALowerLimit(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	catalog.limit = 100 << 10
	q.decideShell("before", 100, 10)
	q.decideShell("ciphertext", 200<<10, 10)
	q.decideShell("reason", 200<<10, 200<<10)
	q.decide("only reason", 200<<10)
	q.decideShell("after", 100, 10)
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(catalog.arrived, []string{"before", "ciphertext", "after"}) {
		t.Errorf("arrived %v", catalog.arrived)
	}
	q.wantEmpty()
	q.wantWithout(catalog, "ciphertext", 200<<10)
	for _, id := range []string{"reason", "only reason"} {
		if kept := q.keptDecisions()[id]; len(kept) != 1 || kept[0].Reason != unsentTooLarge {
			t.Errorf("%s kept as %v, want once as %s", id, reasons(kept), unsentTooLarge)
		}
	}
	if text, _ := q.keptDecisions()["reason"][0].Record["args_ciphertext"].(string); len(text) != 200<<10 {
		t.Errorf("kept %d characters of ciphertext", len(text))
	}
	if got := q.counted(); len(got) != 2 || got[unsentCiphertext] != 1 || got[unsentTooLarge] != 2 {
		t.Errorf("counted %v", got)
	}
	warnings := q.logs.lines(`"level":"WARN"`)
	if len(warnings) != 2 || !strings.Contains(warnings[0], "status 413") || !strings.Contains(warnings[1], "status 413") {
		t.Errorf("%d warnings, want one for each reason, with the answer: %.300q", len(warnings), warnings)
	}
}

// TestLargeDecisionWithoutItsCiphertextToo: it is kept once, whole.
func TestLargeDecisionWithoutItsCiphertextToo(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.decideShell("large", 1200<<10, 1200<<10)
	q.decide("after", 10)
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	kept := q.keptDecisions()["large"]
	if len(kept) != 1 || kept[0].Reason != unsentTooLarge || !slices.Equal(catalog.arrived, []string{"after"}) {
		t.Fatalf("kept as %v, arrived %v", reasons(kept), catalog.arrived)
	}
	if text, _ := kept[0].Record["args_ciphertext"].(string); len(text) != 1200<<10 {
		t.Errorf("kept %d characters of ciphertext", len(text))
	}
}

// TestDecisionBacklogFitsTheLimits: a backlog goes out in requests of at most
// 1 MiB and 100 records, filled as far as that allows.
func TestDecisionBacklogFitsTheLimits(t *testing.T) {
	for _, tc := range []struct{ records, ciphertext, requests int }{{60, 27 << 10, 2}, {250, 100, 3}} {
		q, catalog := newDecisionQueue(t)
		var want []string
		for i := range tc.records {
			want = append(want, fmt.Sprintf("d%03d", i))
			q.decideShell(want[i], tc.ciphertext, 10)
		}
		if err := q.sendDecisions(1000); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(catalog.arrived, want) || catalog.requests != tc.requests || len(catalog.statuses) != 0 {
			t.Errorf("%d decisions: %d arrived in %d requests, refused with %v; want %d requests", tc.records, len(catalog.arrived), catalog.requests, catalog.statuses, tc.requests)
		}
		if len(q.keptDecisions()) != 0 {
			t.Errorf("kept %d", len(q.keptDecisions()))
		}
	}
}

// TestDecisionOfExactlyTheLimit: the limit is on the encoded body, to the byte.
func TestDecisionOfExactlyTheLimit(t *testing.T) {
	for _, over := range []int{0, 1} {
		q, catalog := newDecisionQueue(t)
		q.decideShell("a", 400, 1000)
		if err := q.sendDecisions(100); err != nil {
			t.Fatal(err)
		}
		reason := 1000 + catalogBodyLimit - catalog.sizes[0] + over
		q, catalog = newDecisionQueue(t)
		q.decideShell("a", 400, reason)
		if err := q.sendDecisions(100); err != nil {
			t.Fatal(err)
		}
		if len(catalog.statuses) != 0 || len(q.keptDecisions()) != over {
			t.Errorf("%d over: refused with %v, kept %d", over, catalog.statuses, len(q.keptDecisions()))
		}
		if _, ok := catalog.stored["a"]["args_ciphertext"]; ok != (over == 0) {
			t.Errorf("%d over: sent with its ciphertext: %v", over, ok)
		}
	}
}

// TestRefusedDecisionWithoutItsCiphertext: one that is refused for another
// reason did not arrive, so it is not listed as sent without its ciphertext.
func TestRefusedDecisionWithoutItsCiphertext(t *testing.T) {
	for _, limit := range []int64{catalogBodyLimit, 100 << 10} {
		q, catalog := newDecisionQueue(t)
		catalog.limit = limit
		q.decideShell("refused", 1200<<10, 10)
		q.decide("after", 10)
		catalog.refuse["refused"] = http.StatusBadRequest
		if err := q.sendDecisions(100); err != nil {
			t.Fatal(err)
		}
		st, err := readCollectorState(q.path + ".state")
		if err != nil || len(st.Unsent) != 0 || st.DecisionQuarantined[quarantineCatalogRejected] != 1 || !slices.Equal(catalog.arrived, []string{"after"}) {
			t.Errorf("unsent %v, refused %v, arrived %v, err %v", st.Unsent, st.DecisionQuarantined, catalog.arrived, err)
		}
	}
}

// TestDecisionWithoutItsCiphertextAndAnOutage: it is kept once, when it arrived.
func TestDecisionWithoutItsCiphertextAndAnOutage(t *testing.T) {
	q, catalog := newDecisionQueue(t)
	q.decideShell("large", 1200<<10, 10)
	catalog.answers[1] = http.StatusServiceUnavailable
	if err := q.sendDecisions(100); err == nil {
		t.Fatal("the outage was not reported")
	}
	if kept := q.keptDecisions(); len(kept) != 0 {
		t.Errorf("kept %d decisions while the queue still has them", len(kept))
	}
	if err := q.sendDecisions(100); err != nil {
		t.Fatal(err)
	}
	q.wantWithout(catalog, "large", 1200<<10)
}
