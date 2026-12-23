package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const catalogBodyLimit = 1 << 20

// limitedCatalog is the control plane's audit:flush and credential-events
// routes with their real limits: 1 MiB per body, 100 records, and at most
// 64 KiB of ciphertext in one credential record. It refuses a whole audit:flush
// request for one time or base64 value it cannot read, or for a field or, here,
// the tool "refused" that it does not know.
type limitedCatalog struct {
	mu        sync.Mutex
	limit     int64              // body limit, when a proxy in front has a lower one
	down      func(req int) bool // answers 503 to the nth request
	requests  int
	statuses  []int
	bodySizes []int
	arrived   []string // record IDs in the order they were first stored
	stored    map[string]map[string]any
	unknown   string        // a field this control plane does not know
	front     func(req int) // may change the catalog before the nth request
	html      int           // a status that something in front answers to everything
}

func newLimitedCatalog() *limitedCatalog {
	return &limitedCatalog{limit: catalogBodyLimit, stored: map[string]map[string]any{}}
}

func (c *limitedCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests++
	answer := func(status int, body string) {
		c.statuses = append(c.statuses, status)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
	if c.front != nil {
		c.front(c.requests)
	}
	if c.down != nil && c.down(c.requests) {
		answer(http.StatusServiceUnavailable, `{"error":{"status":"UNAVAILABLE","message":"try later"}}`)
		return
	}
	if c.html != 0 {
		answer(c.html, "<html>Bad Request</html>")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, c.limit))
	if err != nil {
		answer(http.StatusRequestEntityTooLarge, `{"error":{"status":"RESOURCE_EXHAUSTED","message":"request body too large"}}`)
		return
	}
	c.bodySizes = append(c.bodySizes, len(body))
	var req struct {
		Records []map[string]any `json:"records"`
	}
	if json.Unmarshal(body, &req) != nil || len(req.Records) > 100 {
		answer(http.StatusBadRequest, `{"error":{"status":"INVALID_ARGUMENT","message":"invalid request body"}}`)
		return
	}
	if strings.HasSuffix(r.URL.Path, "/credential-events:batchCreate") {
		var results []string
		invalid := 0
		for i, rec := range req.Records {
			cipher, _ := rec["args_ciphertext"].(string)
			raw, _ := base64.StdEncoding.DecodeString(cipher)
			if rec["command"] == "refused" || len(raw) > 64<<10 {
				invalid++
				results = append(results, fmt.Sprintf(`{"index":%d,"status":"INVALID_ARGUMENT","reason":"invalid_value"}`, i))
				continue
			}
			results = append(results, fmt.Sprintf(`{"index":%d,"status":"CREATED"}`, i))
			c.store(fmt.Sprint(rec["args_digest"]), rec)
		}
		answer(http.StatusOK, fmt.Sprintf(`{"results":[%s],"created":%d,"invalid":%d}`, strings.Join(results, ","), len(req.Records)-invalid, invalid))
		return
	}
	for _, rec := range req.Records {
		_, unknown := rec[c.unknown]
		cipher, _ := rec["args_ciphertext"].(string)
		_, badCipher := base64.StdEncoding.DecodeString(cipher)
		_, badTime := time.Parse(time.RFC3339, fmt.Sprint(rec["observed_at"]))
		if unknown || badCipher != nil || badTime != nil || rec["tool"] == "refused" {
			answer(http.StatusBadRequest, `{"error":{"status":"INVALID_ARGUMENT","message":"invalid request body"}}`)
			return
		}
	}
	for _, rec := range req.Records {
		c.store(fmt.Sprint(rec["tool_use_id"]), rec)
	}
	answer(http.StatusOK, fmt.Sprintf(`{"upserted":%d,"received":%d,"skipped":0}`, len(req.Records), len(req.Records)))
}

func (c *limitedCatalog) store(id string, rec map[string]any) {
	if _, ok := c.stored[id]; !ok {
		c.arrived = append(c.arrived, id)
		c.stored[id] = rec
	}
}

type largeQueue struct {
	t       *testing.T
	path    string
	catalog *limitedCatalog
	cfg     fakeCollectorConfig
	logs    *syncLog
}

func newLargeQueue(t *testing.T) *largeQueue {
	catalog := newLimitedCatalog()
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	return &largeQueue{t: t, path: HarnessAuditPath(t.TempDir()), catalog: catalog, logs: &syncLog{},
		cfg: fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}}
}

func (q *largeQueue) append(class, line string) {
	q.t.Helper()
	if err := NewPrivateAuditSpool(q.path, 0).Append(class, []byte(line)); err != nil {
		q.t.Fatal(err)
	}
}

// call queues a hook record with a ciphertext of n characters. The tool
// "malformed" gets a time that the control plane cannot read.
func (q *largeQueue) call(id, tool string, n int) {
	q.t.Helper()
	cipher, at := "", "2026-10-06T12:00:00Z"
	if tool == "malformed" {
		at = "yesterday"
	}
	if n > 0 {
		cipher = `"args_ciphertext":"` + strings.Repeat("QUFB", n/4) + `","recipient_key_ids":["rk-1"],`
	}
	q.append(EventClassHarnessTool, fmt.Sprintf(`{"event_class":"harness_tool","harness_kind":"claude","session_id":"ks_secret","harness_session_id":"sess-1","tool_use_id":%q,"phase":"pre","tool":%q,%s"native_decision":"allow","args_digest":"hmac-sha256:abc","observed_at":%q}`, id, tool, cipher, at))
}

// credentialRun queues a credential record whose ciphertext has n bytes.
func (q *largeQueue) credentialRun(id, command string, n int) {
	q.t.Helper()
	q.append(EventClassCredential, fmt.Sprintf(`{"schema":"kei.proxy-run-event/v1","event_class":"credential","session_id":"ks_secret","observed_at":"2026-10-06T12:00:00Z","command":%q,"args_digest":%q,"args_ciphertext":%q,"recipient_key_ids":["rk-1"],"outcome":"success","exit_code":0}`,
		command, id, base64.StdEncoding.EncodeToString(make([]byte, n))))
}

// start is a new collector process.
func (q *largeQueue) start(batch int) *Collector {
	c := NewCollector(q.path, nil, batch)
	client := NewHarnessAuditFlushClientFromConfig(q.cfg, 10*time.Second)
	client.(*harnessAuditFlushClient).pause = 0
	c.HarnessAuditClient = client
	c.CredentialClient = NewCredentialFlushClientFromConfig(q.cfg, 10*time.Second)
	c.logger = slog.New(slog.NewJSONHandler(q.logs, nil))
	return c
}

func (q *largeQueue) run() {
	q.t.Helper()
	if _, err := q.start(100).Run(context.Background()); err != nil {
		q.t.Fatal(err)
	}
}

func (q *largeQueue) wantArrived(want ...string) {
	q.t.Helper()
	if !slices.Equal(q.catalog.arrived, want) {
		q.t.Errorf("arrived: %v, want %v", q.catalog.arrived, want)
	}
}

func (q *largeQueue) wantEmpty() {
	q.t.Helper()
	if segs, err := NewAuditSpool(q.path, 0).segments(); err != nil || len(segs) != 0 {
		q.t.Errorf("%d segments left, err %v", len(segs), err)
	}
}

type keptLine struct {
	Reason string         `json:"reason"`
	Record map[string]any `json:"record"`
}

// kept returns the records kept on disk, by ID.
func (q *largeQueue) kept() map[string][]keptLine {
	q.t.Helper()
	out := map[string][]keptLine{}
	data, err := os.ReadFile(q.path + ".unsent")
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		q.t.Fatal(err)
	}
	s := bufio.NewScanner(bytes.NewReader(data))
	s.Buffer(nil, 8<<20)
	for s.Scan() {
		var line keptLine
		if err := json.Unmarshal(s.Bytes(), &line); err != nil {
			q.t.Fatalf("damaged line: %v", err)
		}
		id := fmt.Sprint(line.Record["tool_use_id"])
		if line.Record["event_class"] == "credential" {
			id = fmt.Sprint(line.Record["args_digest"])
		}
		out[id] = append(out[id], line)
	}
	return out
}

func (q *largeQueue) wantKept(id, reason string) keptLine {
	q.t.Helper()
	lines := q.kept()[id]
	if len(lines) != 1 || lines[0].Reason != reason {
		q.t.Fatalf("%s kept %d times (%v), want once as %s", id, len(lines), reasons(lines), reason)
	}
	return lines[0]
}

func reasons(lines []keptLine) (out []string) {
	for _, l := range lines {
		out = append(out, l.Reason)
	}
	return out
}

func (q *largeQueue) counted() map[string]int {
	q.t.Helper()
	var st struct {
		Unsent map[string]int `json:"unsent"`
	}
	data, _ := os.ReadFile(q.path + ".state")
	_ = json.Unmarshal(data, &st)
	return st.Unsent
}

// TestLargeBacklogFitsTheBodyLimit: a backlog larger than one request goes out
// in several, none over the limit, filled as far as the limit allows.
func TestLargeBacklogFitsTheBodyLimit(t *testing.T) {
	q := newLargeQueue(t)
	var want []string
	for i := range 60 {
		want = append(want, fmt.Sprintf("c%02d", i))
		q.call(want[i], "Bash", 27<<10)
	}
	q.run()
	q.wantArrived(want...)
	q.wantEmpty()
	if slices.ContainsFunc(q.catalog.statuses, func(s int) bool { return s != http.StatusOK }) || q.catalog.requests != 2 {
		t.Errorf("%d requests answered %v, want 2 accepted", q.catalog.requests, q.catalog.statuses)
	}
	if len(q.kept()) != 0 {
		t.Errorf("kept %v", q.kept())
	}
}

// TestBodyOfExactlyTheLimit: the limit is on the encoded body, to the byte.
func TestBodyOfExactlyTheLimit(t *testing.T) {
	for _, over := range []int{0, 1} {
		q := newLargeQueue(t)
		q.call("a", "Bash", 400<<10)
		q.call("b", "Bash", 0)
		q.run()
		pad := catalogBodyLimit - q.catalog.bodySizes[0] + over
		q = newLargeQueue(t)
		q.call("a", "Bash", 400<<10)
		// < is one byte in the queue and six in the encoded body.
		q.call("b", "Bash"+strings.Repeat("<", pad/6)+strings.Repeat("x", pad%6), 0)
		q.run()
		q.wantArrived("a", "b")
		if q.catalog.requests != 1+over || slices.Contains(q.catalog.statuses, http.StatusRequestEntityTooLarge) {
			t.Errorf("%d over: %d requests %v %v", over, q.catalog.requests, q.catalog.statuses, q.catalog.bodySizes)
		}
	}
}

// TestRecordTooLargeAlone goes without its ciphertext, keeps the full record on
// disk, and the next one arrives.
func TestRecordTooLargeAlone(t *testing.T) {
	q := newLargeQueue(t)
	q.call("before", "Bash", 100)
	q.call("large", "Bash", 1200<<10)
	q.call("after", "Bash", 100)
	q.run()
	q.wantArrived("before", "large", "after")
	q.wantEmpty()
	large := q.catalog.stored["large"]
	if _, ok := large["args_ciphertext"]; ok || large["args_digest"] != "hmac-sha256:abc" || large["recipient_key_ids"] == nil {
		t.Errorf("sent %v", large)
	}
	if q.catalog.stored["after"]["args_ciphertext"] == nil {
		t.Error("a small record lost its ciphertext")
	}
	kept := q.wantKept("large", "ciphertext_not_sent")
	if s, _ := kept.Record["args_ciphertext"].(string); len(s) != 1200<<10 {
		t.Errorf("kept %d characters of ciphertext", len(s))
	}
	if _, ok := kept.Record["session_id"]; ok {
		t.Error("the session token stays on disk")
	}
	if info, err := os.Stat(q.path + ".unsent"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, err %v", info.Mode(), err)
	}
	if got := q.counted(); got["ciphertext_not_sent"] != 1 || len(got) != 1 {
		t.Errorf("counted %v", got)
	}
	lines := q.logs.lines(".unsent")
	if len(lines) != 1 || !strings.Contains(lines[0], `"reason":"ciphertext_not_sent","records":1`) || !strings.Contains(lines[0], `"file_bytes":12`) {
		t.Errorf("log: %v", lines)
	}
}

// TestLowerLimitInFront: a proxy with a lower limit answers 413. The batch is
// split, and only a record that is too large alone goes without ciphertext.
func TestLowerLimitInFront(t *testing.T) {
	q := newLargeQueue(t)
	q.catalog.limit = 100 << 10
	q.call("a", "Bash", 60<<10)
	q.call("b", "Bash", 60<<10)
	q.call("large", "Bash", 200<<10)
	q.call("c", "Bash", 60<<10)
	q.run()
	q.wantArrived("a", "b", "large", "c")
	q.wantKept("large", "ciphertext_not_sent")
	for id, rec := range q.catalog.stored {
		if _, ok := rec["args_ciphertext"]; ok == (id == "large") {
			t.Errorf("%s: ciphertext sent = %v", id, ok)
		}
	}
}

// TestRecordThatCannotBeSent is kept on disk, and the others arrive.
func TestRecordThatCannotBeSent(t *testing.T) {
	q := newLargeQueue(t)
	q.call("a", "Bash", 100)
	q.call("bad", "malformed", 100)
	q.append(EventClassHarnessTool, `{"event_class":"harness_tool","harness_kind":"claude","tool_use_id":"cipher","phase":"pre","tool":"Bash","native_decision":"allow","args_digest":"hmac-sha256:abc","args_ciphertext":"not base64","observed_at":"2026-10-06T12:00:00Z"}`)
	q.call("wide", strings.Repeat("x", 1100<<10), 0)
	q.append(EventClassHarnessTool, `{"event_class":"harness_tool","harness_kind":"other","tool_use_id":"unmapped"}`)
	q.call("b", "Bash", 100)
	q.run()
	q.wantArrived("a", "cipher", "b")
	q.wantEmpty()
	q.wantKept("bad", "malformed")
	q.wantKept("cipher", "ciphertext_not_sent")
	q.wantKept("wide", "too_large")
	q.wantKept("unmapped", "malformed")
	if got := q.counted(); len(got) != 3 || got["ciphertext_not_sent"] != 1 || got["too_large"] != 1 || got["malformed"] != 2 {
		t.Errorf("counted %v", got)
	}
	if q.catalog.requests != 1 {
		t.Errorf("%d requests, want 1", q.catalog.requests)
	}
}

// TestSecondPartFails: when a later request of a batch fails, the cursor stays,
// nothing is kept or counted yet, and a new process sends the batch again.
func TestSecondPartFails(t *testing.T) {
	q := newLargeQueue(t)
	q.call("large", "Bash", 1200<<10)
	q.call("a", "Bash", 700<<10)
	q.call("b", "Bash", 700<<10)
	q.catalog.down = func(req int) bool { return req >= 2 && req <= 4 }
	for range 3 {
		if _, err := q.start(100).Run(context.Background()); err == nil {
			t.Fatal("the failed part was not reported")
		}
		if len(q.kept()) != 0 || len(q.counted()) != 0 {
			t.Fatalf("kept %d, counted %v before the batch was done", len(q.kept()), q.counted())
		}
		q.catalog.down = func(req int) bool { return req == 4 || req == 6 }
	}
	q.catalog.down = nil
	q.run()
	q.wantArrived("large", "a", "b")
	q.wantEmpty()
	q.wantKept("large", "ciphertext_not_sent")
}

// TestCrashBeforeTheCursorIsSaved: the process stops after it kept a record and
// before it saved the cursor. The record is there, and the rest arrives.
func TestCrashBeforeTheCursorIsSaved(t *testing.T) {
	q := newLargeQueue(t)
	q.call("bad", "malformed", 0)
	q.call("a", "Bash", 0)
	if err := os.MkdirAll(q.path+".state/x", 0o700); err != nil { // the state cannot be written
		t.Fatal(err)
	}
	if _, err := q.start(100).Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if len(q.kept()["bad"]) != 1 {
		t.Fatal("the cursor would pass a record that is not on disk yet")
	}
	if err := errors.Join(os.Remove(q.path+".state/x"), os.Remove(q.path+".state")); err != nil {
		t.Fatal(err)
	}
	q.run()
	q.wantArrived("a")
	q.wantEmpty()
}

// TestUnsentFileCannotBeWritten: the cursor waits, so the record is not lost.
func TestUnsentFileCannotBeWritten(t *testing.T) {
	q := newLargeQueue(t)
	q.call("bad", "malformed", 0)
	q.call("a", "Bash", 0)
	if err := os.Mkdir(q.path+".unsent", 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := q.start(100).Run(context.Background()); err == nil {
		t.Fatal("no error")
	}
	if err := os.Remove(q.path + ".unsent"); err != nil {
		t.Fatal(err)
	}
	q.run()
	q.wantKept("bad", "malformed")
	q.wantEmpty()
}

// TestCredentialRecordTooLarge: the same rules for credential records.
func TestCredentialRecordTooLarge(t *testing.T) {
	q := newLargeQueue(t)
	q.credentialRun("a", "tool", 64<<10)
	q.credentialRun("large", "tool", 64<<10+1)
	q.credentialRun("huge", "tool", 900<<10)
	q.credentialRun("bad", "refused", 10)
	q.credentialRun("wide", strings.Repeat("x", 1100<<10), 10)
	q.credentialRun("b", "tool", 10)
	q.run()
	q.wantArrived("a", "large", "huge", "b")
	q.wantEmpty()
	q.wantKept("large", "ciphertext_not_sent")
	q.wantKept("huge", "ciphertext_not_sent")
	q.wantKept("bad", "catalog_rejected")
	q.wantKept("wide", "too_large")
	if _, ok := q.catalog.stored["a"]["args_ciphertext"]; !ok {
		t.Error("a record within the limit lost its ciphertext")
	}
	if _, ok := q.kept()["bad"][0].Record["session_id"]; ok {
		t.Error("the session token stays on disk")
	}
}

// TestUnsentRecordsFollowTheirQueue: kept records of another installation are
// set aside with its queue.
func TestUnsentRecordsFollowTheirQueue(t *testing.T) {
	q := newOwnedQueue(t)
	q.queueWhileDown("a", "a1")
	if err := os.WriteFile(q.path+".unsent", []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	q.run("b")
	if moved, _ := filepath.Glob(q.path + ".set-aside/*/*.unsent"); len(moved) != 1 {
		t.Errorf("moved: %v", moved)
	}
	if _, err := os.Stat(q.path + ".unsent"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("still in B's queue: %v", err)
	}
}

// TestLargeBatchesKeepOrderAndEveryRecord runs random queues with random record
// sizes, batch sizes, body limits, outages and restarts. Half of them hold
// malformed records.
func TestLargeBatchesKeepOrderAndEveryRecord(t *testing.T) {
	for seed := range uint64(24) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			t.Parallel()
			r := rand.New(rand.NewPCG(seed, 1))
			q := newLargeQueue(t)
			if seed%6 != 0 { // most with a small limit: large records are slow to check
				q.catalog.limit = 64 << 10
			}
			q.catalog.down = func(int) bool { return r.IntN(4) == 0 }
			var accepted []string
			malformed, stripped := map[string]bool{}, map[string]bool{}
			queued := 0
			enqueue := func() {
				for range 1 + r.IntN(6) {
					id := fmt.Sprintf("r%03d", queued)
					queued++
					size := int(q.catalog.limit) * []int{0, 1, 20, 50, 110}[r.IntN(5)] / 100
					if seed%2 == 0 && r.IntN(4) == 0 {
						malformed[id] = true
						q.call(id, "malformed", 100)
						continue
					}
					accepted = append(accepted, id)
					stripped[id] = int64(size) >= q.catalog.limit
					q.call(id, "Bash", size)
				}
			}
			for range 3 {
				enqueue()
				_, _ = q.start(1 + r.IntN(8)).Run(context.Background()) // may stop part way
			}
			for try := 0; ; try++ {
				if _, err := q.start(1 + r.IntN(8)).Run(context.Background()); err == nil {
					break
				} else if try == 30 {
					q.catalog.down = nil
				} else if try > 60 {
					t.Fatalf("the queue does not empty: %v", err)
				}
			}
			q.wantArrived(accepted...)
			q.wantEmpty()
			kept := q.kept()
			total := 0
			for i := range queued {
				id := fmt.Sprintf("r%03d", i)
				want := 0
				if malformed[id] || stripped[id] {
					want = 1
				}
				total += want
				if len(kept[id]) != want {
					t.Errorf("%s kept %d times %v, want %d", id, len(kept[id]), reasons(kept[id]), want)
				}
			}
			counted := 0
			for _, n := range q.counted() {
				counted += n
			}
			if counted != total {
				t.Errorf("counted %d, want %d", counted, total)
			}
		})
	}
}

// TestSkippedRecordsAreLogged: the control plane answers 200 and says it
// skipped some. It does not say which, so they are logged, not kept.
func TestSkippedRecordsAreLogged(t *testing.T) {
	q := newLargeQueue(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"upserted":1,"received":2,"skipped":1,"skip_reasons":{"INVALID_OUTCOME":1}}`)
	}))
	defer server.Close()
	q.cfg.controlPlane = server.URL
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(q.logs, nil)))
	defer slog.SetDefault(previous)
	q.call("a", "Bash", 0)
	q.call("b", "Bash", 0)
	q.run()
	if lines := q.logs.lines(`"skipped":1`); len(lines) != 1 || !strings.Contains(lines[0], "INVALID_OUTCOME") {
		t.Errorf("log: %v", lines)
	}
}

// TestRefusedRequestWaits: a 400 or 422 never counts against a record. The
// queue waits with one request per try, and everything arrives when it is over.
func TestRefusedRequestWaits(t *testing.T) {
	for name, fault := range map[string]func(*limitedCatalog, bool){
		"a field every record carries": func(c *limitedCatalog, on bool) { c.unknown = map[bool]string{true: "recipient_key_ids"}[on] },
		"a field one record carries":   func(c *limitedCatalog, on bool) { c.unknown = map[bool]string{true: "skill"}[on] },
		"400 from something in front":  func(c *limitedCatalog, on bool) { c.html = map[bool]int{true: 400}[on] },
		"422 from something in front":  func(c *limitedCatalog, on bool) { c.html = map[bool]int{true: 422}[on] },
	} {
		t.Run(name, func(t *testing.T) {
			q := newLargeQueue(t)
			q.append(EventClassHarnessTool, `{"event_class":"harness_tool","harness_kind":"claude","tool_use_id":"skill","phase":"pre","tool":"Skill","skill":"wiki","native_decision":"allow","args_digest":"hmac-sha256:abc","observed_at":"2026-10-06T12:00:00Z"}`)
			want := []string{"skill"}
			for i := range 120 {
				id := fmt.Sprintf("c%03d", i)
				want = append(want, id)
				q.call(id, "Bash", 100)
			}
			fault(q.catalog, true)
			for try := range 3 {
				_, err := q.start(100).Run(context.Background())
				if err == nil || !strings.Contains(err.Error(), "status 4") {
					t.Fatalf("err %v", err)
				}
				if q.catalog.requests != try+1 {
					t.Fatalf("%d requests in %d tries", q.catalog.requests, try+1)
				}
			}
			if lines := q.logs.lines("flush succeeded"); len(lines) != 0 {
				t.Errorf("logged as a success: %v", lines)
			}
			fault(q.catalog, false)
			q.run()
			q.wantArrived(want...)
			q.wantEmpty()
			if len(q.kept()) != 0 {
				t.Errorf("set aside: %d", len(q.kept()))
			}
		})
	}
}

// TestRollbackInTheMiddle: from the nth request on, or for most requests, the
// control plane does not know a field. No record is set aside.
func TestRollbackInTheMiddle(t *testing.T) {
	for name, refuses := range map[string]func(req int) bool{
		"from the 12th request on": func(req int) bool { return req >= 12 && req < 40 },
		"9 of 10 requests":         func(req int) bool { return req%10 != 0 && req < 100 },
	} {
		t.Run(name, func(t *testing.T) {
			q := newLargeQueue(t)
			q.catalog.limit = 16 << 10 // many small requests per batch
			var want []string
			for i := range 150 {
				want = append(want, fmt.Sprintf("c%03d", i))
				q.call(want[i], "Bash", 1<<10)
			}
			q.catalog.front = func(req int) { q.catalog.unknown = map[bool]string{true: "recipient_key_ids"}[refuses(req)] }
			for try := 0; ; try++ {
				if _, err := q.start(100).Run(context.Background()); err == nil {
					break
				} else if try > 400 {
					t.Fatal(err)
				}
			}
			q.wantArrived(want...)
			q.wantEmpty()
			if len(q.kept()) != 0 {
				t.Errorf("set aside: %d", len(q.kept()))
			}
		})
	}
}

// TestLimitDropsInTheMiddle: a proxy with a limit lower than any record starts
// to answer in the middle of a batch. Every record it stops is in the file, and
// the log says how many and why.
func TestLimitDropsInTheMiddle(t *testing.T) {
	q := newLargeQueue(t)
	for i := range 100 {
		q.call(fmt.Sprintf("c%03d", i), "Bash", 24<<10)
	}
	q.catalog.front = func(req int) {
		if req == 2 {
			q.catalog.limit = 64
		}
	}
	q.run()
	kept := q.kept()
	for i := range 100 {
		id := fmt.Sprintf("c%03d", i)
		if _, ok := q.catalog.stored[id]; ok == (len(kept[id]) == 1) {
			t.Errorf("%s: arrived %v, kept %d times", id, ok, len(kept[id]))
		}
	}
	if len(kept) == 0 || len(kept) == 100 {
		t.Fatalf("%d set aside: the limit did not drop in the middle", len(kept))
	}
	if lines := q.logs.lines(fmt.Sprintf(`"reason":"too_large","records":%d,`, len(kept))); len(lines) != 1 || !strings.Contains(lines[0], "status 413") {
		t.Errorf("log: %v", lines)
	}
}

// TestPartialWriteIsUndone: a disk that fills up during a write leaves the file
// as it was, and the record is kept in full later.
func TestPartialWriteIsUndone(t *testing.T) {
	q := newLargeQueue(t)
	q.call("bad", "malformed", 1000)
	q.call("a", "Bash", 1000)
	writeUnsent = func(f *os.File, data []byte) error {
		_, _ = f.Write(data[:len(data)/2])
		return errors.New("disk full")
	}
	defer func() { writeUnsent = writeAll }()
	for range 2 {
		if _, err := q.start(100).Run(context.Background()); err == nil {
			t.Fatal("no error")
		}
		if info, err := os.Stat(q.path + ".unsent"); err != nil || info.Size() != 0 {
			t.Fatalf("a fragment of %d bytes stays, err %v", info.Size(), err)
		}
	}
	writeUnsent = writeAll
	q.run()
	q.wantKept("bad", "malformed")
}

// TestFragmentOfACrash is closed off, so no record is glued to it.
func TestFragmentOfACrash(t *testing.T) {
	q := newLargeQueue(t)
	q.call("bad", "malformed", 100)
	q.call("a", "Bash", 100)
	const fragment = `{"reason":"malformed","record":{"tool_use`
	if err := os.WriteFile(q.path+".unsent", []byte(fragment), 0o600); err != nil {
		t.Fatal(err)
	}
	q.run()
	data, err := os.ReadFile(q.path + ".unsent")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 2 || lines[0] != fragment || !json.Valid([]byte(lines[1])) {
		t.Errorf("%d lines: %q", len(lines), lines)
	}
}

// TestSendersAtOnceKeepARecordOnce: every sender reads the same queue, and only
// the one that moves the cursor keeps and counts the record.
func TestSendersAtOnceKeepARecordOnce(t *testing.T) {
	for range 5 {
		q := newLargeQueue(t)
		var good []string
		for i := range 6 {
			q.call(fmt.Sprintf("bad%d", i), "malformed", 100)
			good = append(good, fmt.Sprintf("good%d", i))
			q.call(good[i], "Bash", 100)
		}
		var wg sync.WaitGroup
		for range 3 {
			c := q.start(4)
			wg.Go(func() { _, _ = c.Run(context.Background()) })
		}
		wg.Wait()
		q.run()
		q.wantEmpty()
		slices.Sort(q.catalog.arrived)
		q.wantArrived(good...)
		for i := range 6 {
			q.wantKept(fmt.Sprintf("bad%d", i), "malformed")
		}
		if got := q.counted()["malformed"]; got != 6 {
			t.Errorf("counted %d, want 6", got)
		}
	}
}

// TestLargeUnsentFileWarns once it is over the size the docs name.
func TestLargeUnsentFileWarns(t *testing.T) {
	const message = "delete it or move it away"
	for _, over := range []bool{false, true} {
		q := newLargeQueue(t)
		q.call("bad", "malformed", 0)
		q.call("a", "Bash", 0)
		size := 9 << 20
		if over {
			size = 10 << 20
		}
		if err := os.WriteFile(q.path+".unsent", append(bytes.Repeat([]byte(" "), size-1), '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
		q.run()
		if lines := q.logs.lines(message); (len(lines) == 1) != over {
			t.Errorf("over %v: %v", over, lines)
		}
	}
}

// TestRefusedCredentialRequestWaits: that route judges each record in a 200
// answer, so a 400 is about the request.
func TestRefusedCredentialRequestWaits(t *testing.T) {
	q := newLargeQueue(t)
	q.credentialRun("a", "tool", 10)
	q.catalog.html = 400
	if _, err := q.start(100).Run(context.Background()); err == nil || len(q.kept()) != 0 {
		t.Fatalf("err %v, set aside %d", err, len(q.kept()))
	}
	q.catalog.html = 0
	q.run()
	q.wantArrived("a")
	q.wantEmpty()
}
