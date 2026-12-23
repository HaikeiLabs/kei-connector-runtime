package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func advertised(features ...string) *CatalogFeatures {
	f := &CatalogFeatures{}
	f.Set(features)
	return f
}

// marked queues a record without ciphertext that says why.
func (q *largeQueue) marked(id, status, more string) {
	q.t.Helper()
	q.append(EventClassHarnessTool, fmt.Sprintf(`{"event_class":"harness_tool","harness_kind":"claude","harness_session_id":"sess-1","tool_use_id":%q,"phase":"pre","tool":"Write",%s"args_status":%q,"native_decision":"unknown","args_digest":"hmac-sha256:abc","observed_at":"2026-10-06T12:00:00Z"}`, id, more, status))
}

// flush runs a new collector that knows these features.
func (q *largeQueue) flush(features *CatalogFeatures) error {
	c := q.start(100)
	if features != nil {
		WithCatalogFeatures(features)(c)
	}
	_, err := c.Run(context.Background())
	return err
}

func (q *largeQueue) wantStatus(id string, want any) {
	q.t.Helper()
	rec, ok := q.catalog.stored[id]
	if !ok {
		q.t.Fatalf("%s did not arrive", id)
	}
	if got := rec["args_status"]; got != want {
		q.t.Errorf("%s arrived with args_status %v, want %v", id, got, want)
	}
}

// TestArgsStatusNeedsTheFeature: only a control plane that advertises the field
// gets it. Every other one gets the record without it.
func TestArgsStatusNeedsTheFeature(t *testing.T) {
	statuses := []string{"input_unreadable", "input_too_large", "ciphertext_too_large"}
	for name, tc := range map[string]struct {
		features *CatalogFeatures
		sent     bool
	}{
		"advertised":       {advertised(FeatureArgsStatusV1), true},
		"other features":   {advertised(FeatureTraceRefV1, FeatureOutcomeV1), false},
		"none advertised":  {advertised(), false},
		"features unknown": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			q := newLargeQueue(t)
			if !tc.sent {
				q.catalog.unknown = "args_status"
			}
			for _, status := range statuses {
				q.marked(status, status, "")
			}
			q.call("plain", "Bash", 8)
			q.call("large", "Bash", 1200<<10)
			if err := q.flush(tc.features); err != nil {
				t.Fatal(err)
			}
			q.wantArrived(append(statuses, "plain", "large")...)
			want := map[string]any{"large": "ciphertext_too_large"}
			for _, status := range statuses {
				want[status] = status
			}
			for id, status := range want {
				if !tc.sent {
					status = nil
				}
				q.wantStatus(id, status)
			}
			q.wantStatus("plain", nil)
			q.wantEmpty()
			if q.catalog.requests != 1 {
				t.Errorf("%d requests, want 1", q.catalog.requests)
			}
		})
	}
}

// TestArgsStatusFollowsTheContract: the control plane skips a record with a
// status it does not know, or with both a status and a ciphertext, so neither
// is sent.
func TestArgsStatusFollowsTheContract(t *testing.T) {
	q := newLargeQueue(t)
	q.marked("unknown-value", "something_else", "")
	q.marked("both", "input_unreadable", `"args_ciphertext":"QUFB","recipient_key_ids":["rk-1"],`)
	if err := q.flush(advertised(FeatureArgsStatusV1)); err != nil {
		t.Fatal(err)
	}
	q.wantArrived("unknown-value", "both")
	q.wantStatus("unknown-value", nil)
	q.wantStatus("both", nil)
	if q.catalog.stored["both"]["args_ciphertext"] != "QUFB" {
		t.Error("the ciphertext did not arrive")
	}
}

// TestDroppedCiphertextIsMarked: a record whose ciphertext does not fit says so,
// whether the runtime or the control plane found out.
func TestDroppedCiphertextIsMarked(t *testing.T) {
	for name, limit := range map[string]int64{"over the limit": catalogBodyLimit, "lower limit in front": 64 << 10} {
		t.Run(name, func(t *testing.T) {
			q := newLargeQueue(t)
			q.catalog.limit = limit
			q.call("small", "Bash", 400)
			q.call("large", "Bash", int(limit)+4)
			q.append(EventClassHarnessTool, `{"event_class":"harness_tool","harness_kind":"claude","tool_use_id":"not-base64","phase":"pre","tool":"Bash","args_ciphertext":"%","native_decision":"allow","args_digest":"hmac-sha256:abc","observed_at":"2026-10-06T12:00:00Z"}`)
			if err := q.flush(advertised(FeatureArgsStatusV1)); err != nil {
				t.Fatal(err)
			}
			q.wantStatus("small", nil)
			q.wantStatus("large", "ciphertext_too_large")
			q.wantStatus("not-base64", nil) // not a matter of size
			q.wantKept("large", "ciphertext_not_sent")
			q.wantEmpty()
		})
	}
}

// TestRefusedArgsStatusIsLeftOut: while a control plane is being updated, one of
// its servers can advertise the field and another refuse it. The batch is sent
// once more without it.
func TestRefusedArgsStatusIsLeftOut(t *testing.T) {
	q := newLargeQueue(t)
	q.catalog.unknown = "args_status"
	q.call("first", "Bash", 8)
	q.marked("marked-1", "input_unreadable", "")
	q.marked("marked-2", "input_too_large", "")
	q.call("last", "Bash", 8)
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(q.logs, nil)))
	defer slog.SetDefault(previous)
	if err := q.flush(advertised(FeatureArgsStatusV1)); err != nil {
		t.Fatal(err)
	}
	q.wantArrived("first", "marked-1", "marked-2", "last")
	q.wantStatus("marked-1", nil)
	if fmt.Sprint(q.catalog.statuses) != "[400 200]" {
		t.Errorf("answers %v, want one refusal and one success", q.catalog.statuses)
	}
	if lines := q.logs.lines("without args_status"); len(lines) != 1 || !strings.Contains(lines[0], `"records":2`) {
		t.Errorf("the log does not say once that 2 records lost their status: %v", lines)
	}
	q.wantEmpty()
}

// TestRefusedArgsStatusLargeRecord: the same for a record that gets its status
// only after its ciphertext was refused for size.
func TestRefusedArgsStatusLargeRecord(t *testing.T) {
	q := newLargeQueue(t)
	q.catalog.limit, q.catalog.unknown = 64<<10, "args_status"
	q.call("large", "Bash", 64<<10+4)
	if err := q.flush(advertised(FeatureArgsStatusV1)); err != nil {
		t.Fatal(err)
	}
	q.wantStatus("large", nil)
	q.wantKept("large", "ciphertext_not_sent")
	q.wantEmpty()
}

// TestArgsStatusIsRetriedOnlyOnce: a second refusal is not about the field. The
// queue waits, as it does for any refused request.
func TestArgsStatusIsRetriedOnlyOnce(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*limitedCatalog)
		mark bool
		want string
	}{
		"refused again":    {func(c *limitedCatalog) { c.html = http.StatusBadRequest }, true, "[400 400]"},
		"then unavailable": {func(c *limitedCatalog) { c.unknown = "args_status"; c.down = func(n int) bool { return n > 1 } }, true, "[400 503]"},
		"unauthorized":     {func(c *limitedCatalog) { c.html = http.StatusUnauthorized }, true, "[401]"},
		"no status sent":   {func(c *limitedCatalog) { c.html = http.StatusBadRequest }, false, "[400]"},
	} {
		t.Run(name, func(t *testing.T) {
			q := newLargeQueue(t)
			tc.set(q.catalog)
			if tc.mark {
				q.marked("a", "input_unreadable", "")
			} else {
				q.call("a", "Bash", 8)
			}
			if err := q.flush(advertised(FeatureArgsStatusV1)); err == nil {
				t.Fatal("no error, so the queue would move on")
			}
			if got := fmt.Sprint(q.catalog.statuses); got != tc.want {
				t.Errorf("answers %s, want %s", got, tc.want)
			}
			if len(q.kept()) != 0 {
				t.Error("a record was set aside")
			}
			// The control plane is well again: the record arrives, as it was.
			q.catalog.html, q.catalog.unknown, q.catalog.down = 0, "", nil
			if err := q.flush(advertised(FeatureArgsStatusV1)); err != nil {
				t.Fatal(err)
			}
			q.wantArrived("a")
			if tc.mark {
				q.wantStatus("a", "input_unreadable")
			}
			q.wantEmpty()
		})
	}
}

// columnCatalog answers like the control plane's database: an error for a text
// it cannot store.
type columnCatalog struct{ records []map[string]any }

func (c *columnCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Records []map[string]any `json:"records"`
		Events  []map[string]any `json:"events"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &req)
	for _, rec := range append(req.Records, req.Events...) {
		tool, _ := rec["tool"].(string)
		session, _ := rec["harness_session_id"].(string)
		nul := strings.Contains(fmt.Sprint(tool, session, rec["skill"], rec["resources_touched"]), "\x00")
		if nul || utf8.RuneCountInString(tool) > 255 || len(session) > 2600 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
	}
	c.records = append(append(c.records, req.Records...), req.Events...)
	_, _ = io.WriteString(w, `{"upserted":1}`)
}

// TestRecordsHoldOnlyStorableText: whatever a harness calls its tool or its
// session, both routes get text that the control plane can store. Changed text
// says so, and no two values become the same by it, not even if one already looks
// changed.
func TestRecordsHoldOnlyStorableText(t *testing.T) {
	catalog := &columnCatalog{}
	server := httptest.NewServer(catalog)
	defer server.Close()
	cfg := fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}
	path := HarnessAuditPath(t.TempDir())
	long, fits := strings.Repeat("é", 5000), strings.Repeat("é", 255)
	values := []string{"Bash", fits, long, long + "1", fits + "é", "a\x00b", "a\ufffdb", "a\x00\x00b",
		storableText(long, maxToolNameChars), "Bash[changed:1]"}
	changed := []bool{false, false, true, true, true, true, false, true, true, false}
	for i, v := range values {
		line, _ := json.Marshal(map[string]any{"event_class": "harness_tool", "harness_kind": "claude", "phase": "pre", "native_decision": "unknown",
			"args_digest": fmt.Sprintf("sha256:%d", i), "observed_at": "2026-10-06T12:00:00Z",
			"tool": v, "harness_session_id": v + v, "skill": v, "tool_use_id": v, "resources_touched": []string{v, long}})
		if err := NewPrivateAuditSpool(path, 0).Append(EventClassHarnessTool, line); err != nil {
			t.Fatal(err)
		}
	}
	c := NewCollector(path, nil, 100)
	c.HarnessAuditClient = NewHarnessAuditFlushClientFromConfig(cfg, 10*time.Second)
	c.HarnessToolClient = NewHarnessToolFlushClientFromConfig(cfg, 10*time.Second)
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(catalog.records) != 2*len(values) {
		t.Fatalf("%d records arrived on both routes, want %d", len(catalog.records), 2*len(values))
	}
	seen := map[string]bool{}
	n := 0
	for _, rec := range catalog.records {
		if rec["args_digest"] == nil {
			continue // the other route
		}
		tool, session := rec["tool"].(string), rec["harness_session_id"].(string)
		if (tool != values[n]) != changed[n] || changedMark.MatchString(tool) != changed[n] {
			t.Errorf("value %d: arrived as %.40q... (%d characters), want changed = %v", n, tool, utf8.RuneCountInString(tool), changed[n])
		}
		if rec["tool_use_id"] != values[n] {
			t.Errorf("value %d: the call's ID was changed, so sending it again would store it twice", n)
		}
		if resources := rec["resources_touched"].([]any); resources[1] != long {
			t.Errorf("value %d: a long resource was changed", n)
		}
		if changed[n] && tool[0] != values[n][0] {
			t.Errorf("value %d lost its start: %.40q", n, tool)
		}
		if seen[tool] || seen["session "+session] {
			t.Errorf("value %d: two values became the same", n)
		}
		seen[tool], seen["session "+session] = true, true
		n++
	}
}
