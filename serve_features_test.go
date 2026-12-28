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
	mu       sync.Mutex
	answers  []answer
	together int // hold the identity requests until this many have come
	all      chan struct{}
	asked    int
	synced   int // policy bundle requests
	harness  []string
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
		c.synced++
		http.NotFound(w, r)
	case r.Method != http.MethodPost || strings.HasSuffix(r.URL.Path, "/signing-keys"):
		http.NotFound(w, r)
	default:
		if bytes.Contains(body, []byte("tu-late")) {
			c.harness = append(c.harness, string(body))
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
	if c.asked == c.together {
		close(c.all)
	}
	c.mu.Unlock()
	if c.together > 0 {
		<-c.all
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

// restart starts serve and returns after its two first identity requests, the
// collector's and the refresher's. The refresher reads the identity on disk
// before it asks. With diskLast it can do so only after the collector has its
// answer; otherwise nobody gets an answer before it has.
func restart(t *testing.T, diskLast bool, answers ...answer) *startup {
	t.Helper()
	cat := &limitedCatalog{answers: answers, all: make(chan struct{})}
	srv := httptest.NewServer(cat)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	storeBundle(t, dir, "ws-fixture-0001")
	cfg := supervisedServeConfig(srv.URL, dir)
	cfg.AuditPath = filepath.Join(dir, "audit.jsonl")
	s := &startup{cat: cat, cfg: cfg}
	if !diskLast {
		cat.together = 2
		s.serveRun = startServe(t, cfg)
		eventually(t, "both identity requests", func() bool { return cat.requests() >= 2 })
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
	eventually(t, "the collector to know its installation", func() bool {
		_, err := os.Stat(cfg.AuditPath + ".owner")
		return err == nil
	})
	if n := cat.requests(); n != 1 {
		t.Fatalf("%d identity requests while the store is locked, want the collector's only", n)
	}
	lock.Close()
	eventually(t, "the refresher's identity request", func() bool { return cat.requests() >= 2 })
	return s
}

// waitForSync returns when the refresher has passed on the catalog's identity:
// it asks for the bundle after that.
func (s *startup) waitForSync(t *testing.T) {
	t.Helper()
	eventually(t, "a policy sync", func() bool {
		s.cat.mu.Lock()
		defer s.cat.mu.Unlock()
		return s.cat.synced > 0
	})
}

// wantTree spools a harness record, stops serve, and checks that the record
// arrived and whether it had a session tree.
func (s *startup) wantTree(t *testing.T, want bool) {
	t.Helper()
	f, err := os.OpenFile(s.cfg.AuditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(strings.Replace(harnessToolLine, "tu-1", "tu-late", 1) + "\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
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

func TestServeKeepsTheFeaturesTheCatalogNamed(t *testing.T) {
	const inst, ws = "inst-fixture-0001", "ws-fixture-0001"
	for name, diskLast := range map[string]bool{
		"the identity on disk is read after the first answer":  true,
		"the identity on disk is read before the first answer": false,
	} {
		t.Run(name, func(t *testing.T) {
			restart(t, diskLast, answer{inst, ws, trace}).wantTree(t, true)
		})
		t.Run(name+", of another installation", func(t *testing.T) {
			restart(t, diskLast, answer{"inst-new", "ws-new", trace}).wantTree(t, true)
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
			s.waitForSync(t)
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
			s.waitForSync(t)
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
