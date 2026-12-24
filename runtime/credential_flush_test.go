package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
)

const credentialEventsPath = "/api/v1/runtime/credential-events:batchCreate"

// credentialRunLine is a spooled credential run record, as `kei-proxy run`
// writes it (internal/run/run.go runAuditEvent): the raw ks_ session is in
// session_id and never leaves the runtime.
func credentialRunLine(i int) string {
	return fmt.Sprintf(`{"schema":"kei.proxy-run-event/v1","event_class":"credential","observed_at":%q,"connector_ids":["conn-1"],"fields":["token"],"command":"gh","args_digest":"sha256:%064x","outcome":"success","exit_code":0,"session_id":"ks_run_%d"}`,
		time.Now().UTC().Format(time.RFC3339Nano), i, i)
}

// credentialWire is the catalog's allowlist for a credential run record
// (kei-policy-catalog#659, pkg/auditrecord/credential_run.go): it decodes
// with DisallowUnknownFields and refuses a raw session_id.
type credentialWire struct {
	Schema          string   `json:"schema"`
	EventClass      string   `json:"event_class"`
	ObservedAt      string   `json:"observed_at"`
	ConnectorIDs    []string `json:"connector_ids,omitempty"`
	Fields          []string `json:"fields,omitempty"`
	Command         string   `json:"command"`
	ArgsDigest      string   `json:"args_digest"`
	DigestKeyID     *string  `json:"digest_key_id,omitempty"`
	ArgsCiphertext  []byte   `json:"args_ciphertext,omitempty"`
	RecipientKeyIDs []string `json:"recipient_key_ids,omitempty"`
	Outcome         string   `json:"outcome"`
	ExitCode        int32    `json:"exit_code"`
	SessionID       *string  `json:"session_id,omitempty"`
	SessionRef      *string  `json:"session_ref,omitempty"`
}

var catalogSessionRef = regexp.MustCompile(`^ks:[0-9a-f]{32}$`)

// credentialCatalog fakes POST credential-events:batchCreate. status, when
// set, is returned for every request instead of per-item results (404 is an
// older catalog without the route). invalid lists record indexes it answers
// INVALID_ARGUMENT for.
type credentialCatalog struct {
	status  int
	invalid map[int]bool

	mu       sync.Mutex
	requests int
	records  []credentialWire
	reasons  []string
	other    int // requests to any other route
}

func (c *credentialCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.Path != credentialEventsPath {
		c.other++
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": 0, "received": 0, "skipped": 0})
		return
	}
	c.requests++
	if c.status != 0 {
		http.Error(w, `{"error":{"status":"NOT_FOUND"}}`, c.status)
		return
	}
	var env struct {
		Records []json.RawMessage `json:"records"`
	}
	if err := json.Unmarshal(body, &env); err != nil || len(env.Records) == 0 || len(env.Records) > 100 {
		http.Error(w, "bad envelope", http.StatusBadRequest)
		return
	}
	type result struct {
		Index    int    `json:"index"`
		RecordID string `json:"record_id,omitempty"`
		Status   string `json:"status"`
		Reason   string `json:"reason,omitempty"`
	}
	var results []result
	created, invalid := 0, 0
	for i, raw := range env.Records {
		var rec credentialWire
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		reason := ""
		switch err := dec.Decode(&rec); {
		case err != nil:
			reason = "invalid_record"
		case rec.SessionID != nil:
			reason = "raw_session_id_not_accepted"
		case rec.SessionRef != nil && !catalogSessionRef.MatchString(*rec.SessionRef):
			reason = "invalid_session_ref"
		case c.invalid[len(c.records)+i]:
			reason = "invalid_value"
		}
		if reason != "" {
			invalid++
			c.reasons = append(c.reasons, reason)
			results = append(results, result{Index: i, Status: "INVALID_ARGUMENT", Reason: reason})
			continue
		}
		created++
		c.records = append(c.records, rec)
		results = append(results, result{Index: i, RecordID: fmt.Sprintf("rec-%d", len(c.records)), Status: "CREATED"})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"results": results, "created": created, "already_exists": 0, "invalid": invalid})
}

// credentialCollector returns a collector over a fresh spool holding lines,
// with the credential client the daemon and the standalone collector use.
func credentialCollector(t *testing.T, catalog http.Handler, lines ...string) (*Collector, *AuditSpool) {
	t.Helper()
	server := httptest.NewServer(catalog)
	t.Cleanup(server.Close)
	path := filepath.Join(t.TempDir(), "audit", "harness-tool.jsonl")
	spool := NewPrivateAuditSpool(path, 0)
	appendCredential(t, spool, lines...)
	cfg := fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}
	c := NewCollector(path, NewABACFlushClientFromConfig(cfg, time.Second), 100)
	c.CredentialClient = NewCredentialFlushClientFromConfig(cfg, time.Second)
	if c.CredentialClient == nil {
		t.Fatal("NewCredentialFlushClientFromConfig returned nil with a runtime token")
	}
	return c, spool
}

func appendCredential(t *testing.T, spool *AuditSpool, lines ...string) {
	t.Helper()
	for _, line := range lines {
		if err := spool.Append(EventClassCredential, []byte(line)); err != nil {
			t.Fatal(err)
		}
	}
}

// Acceptance (HAI-1413): a spooled credential record produces one POST and
// advances the cursor. The record carries the hashed session_ref, never the
// raw ks_ token, and only the fields the catalog accepts.
func TestCollectorShipsCredentialRecord(t *testing.T) {
	catalog := &credentialCatalog{}
	c, _ := credentialCollector(t, catalog, credentialRunLine(1))
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatalf("collector run: %v", err)
		}
	}
	if catalog.requests != 1 {
		t.Fatalf("got %d credential POSTs, want 1 (the cursor did not advance)", catalog.requests)
	}
	if len(catalog.reasons) != 0 {
		t.Fatalf("catalog refused the record: %v", catalog.reasons)
	}
	if len(catalog.records) != 1 {
		t.Fatalf("catalog stored %d records, want 1", len(catalog.records))
	}
	rec := catalog.records[0]
	if rec.SessionRef == nil || *rec.SessionRef != sessionid.KSRef("ks_run_1") {
		t.Fatalf("session_ref = %v, want %s", rec.SessionRef, sessionid.KSRef("ks_run_1"))
	}
	if rec.Command != "gh" || rec.Outcome != "success" || len(rec.ConnectorIDs) != 1 {
		t.Fatalf("record fields lost: %+v", rec)
	}
}

// A record without a ks_ session ships without session_ref.
func TestCredentialRecordWithoutSession(t *testing.T) {
	catalog := &credentialCatalog{}
	line := strings.Replace(credentialRunLine(2), `,"session_id":"ks_run_2"`, "", 1)
	c, _ := credentialCollector(t, catalog, line)
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(catalog.records) != 1 || catalog.records[0].SessionRef != nil {
		t.Fatalf("records = %+v, want one without session_ref", catalog.records)
	}
}

// An older catalog has no credential-events route and answers 404. The
// collector tolerates it: the flush succeeds, other record classes ship, and
// the credential records are dropped as they were before this route existed,
// so the spool never stalls.
func TestCredentialRouteMissingOnOldCatalog(t *testing.T) {
	catalog := &credentialCatalog{status: http.StatusNotFound}
	c, spool := credentialCollector(t, catalog, credentialRunLine(1))
	if err := spool.Append(EventClassDecision, []byte(traceDecisionSDK)); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatalf("collector run against an old catalog: %v", err)
		}
	}
	if catalog.requests != 1 {
		t.Fatalf("got %d credential POSTs, want 1 (no retry of a missing route)", catalog.requests)
	}
	if catalog.other == 0 {
		t.Fatal("the decision record did not ship")
	}
}

// A record the catalog refuses (per-item INVALID_ARGUMENT) is not retried;
// the rest of the batch is stored.
func TestCredentialInvalidItemIsNotRetried(t *testing.T) {
	catalog := &credentialCatalog{invalid: map[int]bool{0: true}}
	c, _ := credentialCollector(t, catalog, credentialRunLine(1), credentialRunLine(2))
	for range 2 {
		if _, err := c.Run(context.Background()); err != nil {
			t.Fatalf("collector run: %v", err)
		}
	}
	if catalog.requests != 1 || len(catalog.records) != 1 || len(catalog.reasons) != 1 {
		t.Fatalf("requests %d, stored %d, refused %v; want 1, 1, one refusal", catalog.requests, len(catalog.records), catalog.reasons)
	}
}

// A transient failure (503) keeps the cursor, so the record ships on retry.
func TestCredentialTransientFailureRetries(t *testing.T) {
	catalog := &credentialCatalog{status: http.StatusServiceUnavailable}
	c, _ := credentialCollector(t, catalog, credentialRunLine(1))
	if _, err := c.Run(context.Background()); err == nil {
		t.Fatal("a 503 was not reported as a flush error")
	}
	catalog.mu.Lock()
	catalog.status = 0
	catalog.mu.Unlock()
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(catalog.records) != 1 {
		t.Fatalf("stored %d records after the retry, want 1", len(catalog.records))
	}
}

// The catalog takes at most 100 records per request.
func TestCredentialFlushChunks(t *testing.T) {
	catalog := &credentialCatalog{}
	lines := make([]string, 150)
	for i := range lines {
		lines[i] = credentialRunLine(i)
	}
	c, _ := credentialCollector(t, catalog, lines...)
	c.batchSize = 1000
	if _, err := c.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(catalog.records) != 150 || catalog.requests < 2 {
		t.Fatalf("stored %d records in %d requests, want 150 in at least 2", len(catalog.records), catalog.requests)
	}
}

// Without a runtime token there is nothing to authenticate the route with.
func TestCredentialClientNeedsAToken(t *testing.T) {
	if got := NewCredentialFlushClientFromConfig(fakeCollectorConfig{controlPlane: "http://x"}, time.Second); got != nil {
		t.Fatalf("client without a token = %v, want nil", got)
	}
}

// The serve daemon's collector (StartCollector) ships credential records too.
func TestStartCollectorShipsCredentialRecords(t *testing.T) {
	got := make(chan struct{}, 1)
	catalog := &credentialCatalog{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		catalog.ServeHTTP(w, r)
		if r.URL.Path == credentialEventsPath {
			select {
			case got <- struct{}{}:
			default:
			}
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "audit", "harness-tool.jsonl")
	appendCredential(t, NewPrivateAuditSpool(path, 0), credentialRunLine(1))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := StartCollector(ctx, fakeCollectorConfig{isRuntime: true, token: "tok", controlPlane: server.URL}, path, time.Hour, time.Second)
	defer stop()
	select {
	case <-got:
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon collector never posted the credential record")
	}
}

// BenchmarkCredentialMapAndChunk is the collector's cost to map one full
// chunk (100 spool records) to the catalog's shape and encode it.
func BenchmarkCredentialMapAndChunk(b *testing.B) {
	raw := make([]json.RawMessage, credentialEventsBatchMax)
	for i := range raw {
		raw[i] = json.RawMessage(credentialRunLine(i))
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out := make([]credentialItem, 0, len(raw))
		for _, r := range raw {
			rec, ok := credentialRunRecordFrom(r)
			if !ok {
				b.Fatal("record dropped")
			}
			out = append(out, credentialItem{raw: r, rec: rec})
		}
		if _, err := credentialFits(out); err != nil {
			b.Fatal(err)
		}
	}
}
