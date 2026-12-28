package connectorruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// answer is one reply to an identity request; the zero value is a 429.
type answer struct {
	installation, workspace string
	features                []string
}

var trace = []string{keiruntime.FeatureTraceRefV1}

// limitedCatalog gives the identity requests the answers in turn and refuses
// what comes after them, and every heartbeat, with 429. It keeps the bodies in
// which harness records arrive.
type limitedCatalog struct {
	mu      sync.Mutex
	answers []answer
	hold    bool // answer no identity request before two have come
	asked   int
	harness []string

	// Closed once: two identity requests came, the record queued before the
	// start arrived, the policy bundle was asked for.
	askedTwice, shipped, synced chan struct{}
}

func (c *limitedCatalog) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	if r.URL.Path == "/api/v1/runtime/whoami" {
		c.whoami(w)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case r.URL.Path == "/api/v1/runtime:heartbeat":
		refuse(w)
	case strings.HasPrefix(r.URL.Path, "/api/v1/runtime/policy-bundles/"):
		closeOnce(c.synced)
		http.NotFound(w, r)
	case r.Method != http.MethodPost || strings.HasSuffix(r.URL.Path, "/signing-keys"):
		http.NotFound(w, r)
	default:
		if bytes.Contains(body, []byte("tu-late")) {
			c.harness = append(c.harness, string(body))
		}
		if bytes.Contains(body, []byte("tu-early")) {
			closeOnce(c.shipped)
		}
		var batch map[string]json.RawMessage
		_ = json.Unmarshal(body, &batch)
		n := 1
		for _, v := range batch {
			var list []json.RawMessage
			if json.Unmarshal(v, &list) == nil {
				n = len(list)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": n, "received": n, "skipped": 0, "created": n})
	}
}

func (c *limitedCatalog) whoami(w http.ResponseWriter) {
	c.mu.Lock()
	var a answer
	if c.asked < len(c.answers) {
		a = c.answers[c.asked]
	}
	c.asked++
	if c.asked == 2 {
		close(c.askedTwice)
	}
	c.mu.Unlock()
	if c.hold {
		<-c.askedTwice
	}
	if a.installation == "" {
		refuse(w)
		return
	}
	_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: a.installation, OrgID: "org-fixture-0001", WorkspaceID: &a.workspace, Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: a.features})
}

func refuse(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "60")
	w.WriteHeader(http.StatusTooManyRequests)
}

// closeOnce closes ch. The caller holds the catalog's lock.
func closeOnce(ch chan struct{}) {
	select {
	case <-ch:
	default:
		close(ch)
	}
}

func await(t *testing.T, what string, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(30 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func (c *limitedCatalog) requests() int { c.mu.Lock(); defer c.mu.Unlock(); return c.asked }

// onLog runs do when msg is logged.
type onLog struct {
	slog.Handler
	msg string
	do  func()
}

func (h onLog) Handle(ctx context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.do()
	}
	return h.Handler.Handle(ctx, r)
}

// startup is a serve that starts with a stored bundle, as after a restart.
type startup struct {
	*serveRun
	cat *limitedCatalog
	cfg Config
}

// storeBundle stores a bundle for the workspace.
func storeBundle(t *testing.T, dir, workspace string) {
	t.Helper()
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := bytes.ReplaceAll(releaseServeBundle(t), []byte("ws-fixture-0001"), []byte(workspace))
	if _, err := store.Activate(raw, "inst-fixture-0001", "org-fixture-0001", workspace, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
}

// restart starts serve and fixes the order of its first two identity answers,
// the collector's and the refresher's, and of the identity on disk, which the
// refresher reads before it asks:
//
//   - diskLast: the collector's answer is in use, then the disk is read, then
//     the refresher asks.
//   - otherwise: the disk is read, then both get their answers. Which of them
//     gets the first is open, so give both the same. Both are in use when
//     restart returns.
//
// An answer of the collector is in use when the record queued before the start
// arrives, and one of the refresher when it asks for the bundle.
func restart(t *testing.T, diskLast bool, answers ...answer) *startup {
	t.Helper()
	cat := &limitedCatalog{answers: answers, hold: !diskLast,
		askedTwice: make(chan struct{}), shipped: make(chan struct{}), synced: make(chan struct{})}
	srv := httptest.NewServer(cat)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	storeBundle(t, dir, "ws-fixture-0001")
	cfg := supervisedServeConfig(srv.URL, dir)
	cfg.AuditPath = filepath.Join(dir, "audit.jsonl")
	s := &startup{cat: cat, cfg: cfg}
	// The queue is the installation's that the answers name. Without an owner it
	// would count as the stored bundle's, and be set aside if that is another.
	owner := `{"installation_id":"` + answers[0].installation + `"}`
	if err := os.WriteFile(cfg.AuditPath+".owner", []byte(owner), 0o600); err != nil {
		t.Fatal(err)
	}
	s.queue(t, "tu-early")
	if !diskLast {
		s.serveRun = startServe(t, cfg)
		await(t, "the collector to use its answer", cat.shipped)
		await(t, "the refresher to use its answer", cat.synced)
		return s
	}

	// serve reports a trimmed session map after it has claimed the state
	// directory and before it starts its workers. The store is locked there.
	old := `{"version":1,"sessions":[{"trace_session_id":"0197f7a0-0000-7000-8000-000000000002","kind":"claude","harness_session_id":"old","source":"harness","last_used":"2020-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(filepath.Join(dir, sessionid.FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "policy", "state.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close() // lets the refresher go on
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	slog.SetDefault(slog.New(onLog{slog.NewTextHandler(io.Discard, nil), "runtime_session_map_trimmed", func() {
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Error(err)
		}
	}}))
	s.serveRun = startServe(t, cfg)
	await(t, "the collector to use its answer", cat.shipped)
	if n := cat.requests(); n != 1 {
		t.Fatalf("%d identity requests while the store is locked, want the collector's only", n)
	}
	lock.Close()
	await(t, "the refresher's identity request", cat.askedTwice)
	return s
}

// queue adds a harness record to the audit queue.
func (s *startup) queue(t *testing.T, toolUse string) {
	t.Helper()
	f, err := os.OpenFile(s.cfg.AuditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Replace(harnessToolLine, "tu-1", toolUse, 1) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// wantTree queues a harness record, stops serve, and checks that the record
// arrived and whether it had a session tree.
func (s *startup) wantTree(t *testing.T, want bool) {
	t.Helper()
	s.queue(t, "tu-late")
	s.cancel()
	s.exit(t)
	s.cat.mu.Lock()
	defer s.cat.mu.Unlock()
	if len(s.cat.harness) == 0 {
		t.Fatal("the record did not arrive")
	}
	if got := strings.Contains(s.cat.harness[0], "trace_session_id"); got != want {
		t.Errorf("the record has a session tree: %v, want %v", got, want)
	}
}

// answers gives a to the collector only, or to both when their order is open.
func answers(diskLast bool, a answer) []answer {
	if diskLast {
		return []answer{a}
	}
	return []answer{a, a}
}

func TestServeKeepsTheFeaturesTheCatalogNamed(t *testing.T) {
	const inst, ws = "inst-fixture-0001", "ws-fixture-0001"
	for name, diskLast := range map[string]bool{
		"the identity on disk is read after the first answer":  true,
		"the identity on disk is read before the first answer": false,
	} {
		t.Run(name, func(t *testing.T) {
			restart(t, diskLast, answers(diskLast, answer{inst, ws, trace})...).wantTree(t, true)
		})
		t.Run(name+", of another installation", func(t *testing.T) {
			restart(t, diskLast, answers(diskLast, answer{"inst-new", "ws-new", trace})...).wantTree(t, true)
		})
	}
}

func TestServeDropsFeaturesTheCatalogNoLongerNames(t *testing.T) {
	const inst, ws = "inst-fixture-0001", "ws-fixture-0001"
	for name, answers := range map[string][]answer{
		"an empty list":     {{inst, ws, trace}, {inst, ws, nil}},
		"another workspace": {{inst, ws, trace}, {inst, "ws-new", nil}},
		// A new token: the bundle on disk is still the old installation's.
		"another installation": {{"inst-new", "ws-new", nil}, {"inst-new", "ws-new", nil}},
	} {
		t.Run(name, func(t *testing.T) {
			s := restart(t, true, answers...)
			await(t, "the refresher to use its answer", s.cat.synced)
			s.wantTree(t, false)
		})
	}
}

// A request that finds the bundle moved to another workspace asks for the
// identity itself. The features of that answer count too.
func TestServeTakesTheFeaturesOfAMovedWorkspace(t *testing.T) {
	const inst, ws = "inst-fixture-0001", "ws-fixture-0001"
	for name, tc := range map[string]struct{ before, after []string }{
		"without the feature": {trace, nil},
		"with the feature":    {nil, trace},
	} {
		t.Run(name, func(t *testing.T) {
			first := answer{inst, ws, tc.before}
			s := restart(t, false, first, first, answer{inst, "ws-new", tc.after})
			storeBundle(t, s.cfg.RuntimeStateDir, "ws-new")
			req, err := http.NewRequest(http.MethodPut, "http://localhost/v1/session", strings.NewReader(`{"schema":"kei.session/v2","source":"discord","external_id":"ext-alice"}`))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+heartbeatTestToken)
			resp, err := s.client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if n := s.cat.requests(); resp.StatusCode != http.StatusCreated || n != 3 {
				t.Fatalf("PUT /v1/session = %d after %d identity requests, want 201 after 3", resp.StatusCode, n)
			}
			s.wantTree(t, tc.after != nil)
		})
	}
}
