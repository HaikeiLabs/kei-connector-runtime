package connectorruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

func TestIdentityFromRootCarriesContractFeatures(t *testing.T) {
	id := identityFromRoot(&RuntimeIdentity{ID: "inst-1", OrgID: "org-1", Platform: "local", ContractFeatures: []string{keiruntime.FeatureTraceRefV1}})
	if len(id.ContractFeatures) != 1 || id.ContractFeatures[0] != keiruntime.FeatureTraceRefV1 {
		t.Fatalf("identityFromRoot ContractFeatures = %v, want [trace_ref_v1]", id.ContractFeatures)
	}
}

type featureAdvertisingClient struct{ features []string }

func (c featureAdvertisingClient) Heartbeat(context.Context, string, keiruntime.HeartbeatReport) (*keiruntime.HeartbeatResponse, error) {
	return &keiruntime.HeartbeatResponse{ContractFeatures: c.features}, nil
}

func TestServeHeartbeatRecordsContractFeatures(t *testing.T) {
	var features keiruntime.CatalogFeatures
	cfg := Config{RuntimeHeartbeatInterval: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- serveHeartbeat(cfg, featureAdvertisingClient{features: []string{keiruntime.FeatureTraceRefV1}}, func() *keiruntime.Identity { return nil }, &features, nil)(ctx)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for !features.Has(keiruntime.FeatureTraceRefV1) {
		if time.Now().After(deadline) {
			t.Fatal("the heartbeat response's contract_features never reached the feature set")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
}

type afterLog struct {
	slog.Handler
	msg string
	do  func()
}

func (h afterLog) Handle(_ context.Context, r slog.Record) error {
	if r.Message == h.msg {
		h.do()
	}
	return nil
}

// TestServeTakesFeaturesFromAnswersOnly checks how serve wires the features:
// the collector, the policy refresher and the socket take them from the
// answers they get, and nothing else sets them. What an answer does to them is
// tested in the runtime package.
func TestServeTakesFeaturesFromAnswersOnly(t *testing.T) {
	type answer struct {
		workspace string
		features  []string
	}
	named := []string{keiruntime.FeatureTraceRefV1, keiruntime.FeatureSpawnedRunsV1}
	asked, answers, synced, shipped := make(chan struct{}, 9), make(chan answer, 1), make(chan struct{}, 9), make(chan string, 9)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/v1/runtime/whoami":
			asked <- struct{}{}
			select {
			case a := <-answers:
				_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &a.workspace, Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: a.features})
			case <-r.Context().Done():
			}
		case r.URL.Path == "/api/v1/runtime:heartbeat":
			w.WriteHeader(http.StatusTooManyRequests) // its answer would name features too
		case strings.HasPrefix(r.URL.Path, "/api/v1/runtime/policy-bundles/"):
			synced <- struct{}{}
			http.NotFound(w, r)
		case r.Method != http.MethodPost || strings.HasSuffix(r.URL.Path, "/signing-keys"):
			http.NotFound(w, r)
		default: // a batch with the one queued record
			if bytes.Contains(body, []byte("tu-1")) {
				shipped <- string(body)
			}
			_, _ = io.WriteString(w, `{"upserted":1,"received":1,"created":1,"skipped":0}`)
		}
	}))
	t.Cleanup(server.Close) // after serve has stopped

	dir := t.TempDir()
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	activate := func(workspace string) {
		t.Helper()
		raw := bytes.ReplaceAll(releaseServeBundle(t), []byte("ws-fixture-0001"), []byte(workspace))
		if _, err := store.Activate(raw, "inst-fixture-0001", "org-fixture-0001", workspace, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
	}
	activate("ws-fixture-0001")
	cfg := supervisedServeConfig(server.URL, dir)
	cfg.RuntimeToken, cfg.AuditPath = credTestToken, filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(cfg.AuditPath, []byte(harnessToolLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The refresher reads the stored identity only after the collector has used
	// its answer.
	unlock := holdRefresherAtStart(t, dir)
	run := startServe(t, cfg)
	client := run.client()
	client.Timeout = 20 * time.Second
	wantTrace := func(when string, want bool) {
		t.Helper()
		id, _ := startServeNamedSession(t, client, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-alice"}`)
		get := socketDoSession(t, client, http.MethodGet, "/v1/session", id, "")
		if got := strings.Contains(get.dump, `"trace":`); get.code != http.StatusOK || got != want {
			t.Errorf("%s: the session has a trace: %v, want %v: %s", when, got, want, get.dump)
		}
	}

	receive(t, "the collector's identity request", asked)
	answers <- answer{"ws-fixture-0001", named}
	if record := receive(t, "the queued record", shipped); !strings.Contains(record, "trace_session_id") {
		t.Errorf("the collector did not use the features of its answer: %s", record)
	}
	wantTrace("before the refresher knows an identity", true)
	unlock()
	receive(t, "the refresher's identity request", asked)
	wantTrace("after the stored identity", true)
	answers <- answer{"ws-fixture-0001", nil}
	receive(t, "the policy sync", synced)
	wantTrace("after the refresher's answer without features", false)
	activate("ws-new")
	answers <- answer{"ws-new", named}
	wantTrace("after the answer for the moved workspace", true)
}

// TestServeJoinsQueuedSpawnedRecords: a spawned harness's record that is queued
// before serve starts joins its parent, however early it is sent. The
// collector's own identity request lets the queue go, while the policy
// refresher does not know the installation yet.
func TestServeJoinsQueuedSpawnedRecords(t *testing.T) {
	const otherInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e60"
	for _, tc := range []struct {
		name, parentInstallation string
		stopAtOnce, joined       bool
	}{
		{"running", heartbeatSpawnedInstallation, false, true},
		{"stopped at once", heartbeatSpawnedInstallation, true, true},
		{"running, parent on another installation", otherInstallation, false, false},
		{"stopped at once, parent on another installation", otherInstallation, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			catalog, _ := newTraceCatalog(t)
			catalog.installationID = heartbeatSpawnedInstallation
			catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
			var answer atomic.Bool
			asked := make(chan struct{}, 9)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/runtime/whoami" && !answer.Load() {
					asked <- struct{}{}
					<-r.Context().Done()
					return
				}
				catalog.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)

			dir, parent := t.TempDir(), uuid.Must(uuid.NewV7()).String()
			t.Setenv("KEI_PARENT_INSTALLATION_ID", tc.parentInstallation)
			t.Setenv("KEI_PARENT_TRACE_SESSION_ID", parent)
			t.Setenv("KEI_PARENT_AGENT_RUN_ID", uuid.Must(uuid.NewV7()).String())
			claudeHook(t, dir, claudeRootPre)
			sent := func() []map[string]json.RawMessage { return catalog.records("tool_use_id", "tu-root") }

			if tc.stopAtOnce {
				run := startServe(t, supervisedServeConfig(server.URL, dir))
				receive(t, "the first identity request", asked)
				receive(t, "the second identity request", asked)
				answer.Store(true) // only for the final flush: the stop ends these two
				run.cancel()
				run.exit(t)
			} else {
				store, err := policybundle.OpenStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				bundle := bytes.ReplaceAll(releaseServeBundle(t), []byte("inst-fixture-0001"), []byte(heartbeatSpawnedInstallation))
				if _, err := store.Activate(bundle, heartbeatSpawnedInstallation, "org-fixture-0001", "ws-fixture-0001", time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
				unlock := holdRefresherAtStart(t, dir)
				answer.Store(true)
				run := startServe(t, supervisedServeConfig(server.URL, dir))
				eventually(t, "the queued record", func() bool { return len(sent()) > 0 })
				unlock()
				run.cancel()
				run.exit(t)
			}

			recs := sent()
			if len(recs) == 0 {
				t.Fatal("the queued record was not sent")
			}
			for _, rec := range recs {
				if got := traceOf(t, rec).TraceSessionID; (got == parent) != tc.joined {
					t.Errorf("trace_session_id = %s, parent session %s, want joined: %v", got, parent, tc.joined)
				}
			}
		})
	}
}

// TestServeJoinsParentsByTheAnswer: the stored policy names the installation of
// an earlier credential, and the policy refresher has passed that on but has no
// answer of its own yet. Only a parent on the installation the control plane
// answered with is joined.
func TestServeJoinsParentsByTheAnswer(t *testing.T) {
	const earlier = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e60"
	for name, tc := range map[string]struct {
		parentInstallation string
		joined             bool
	}{
		"parent on this installation":        {heartbeatSpawnedInstallation, true},
		"parent on the earlier installation": {earlier, false},
	} {
		t.Run(name, func(t *testing.T) {
			catalog, _ := newTraceCatalog(t)
			catalog.installationID = heartbeatSpawnedInstallation
			catalog.contractFeatures = append(catalog.contractFeatures, keiruntime.FeatureSpawnedRunsV1)
			var requests atomic.Int32
			asked := make(chan struct{}, 9)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api/v1/runtime/whoami" {
					first := requests.Add(1) == 1
					asked <- struct{}{}
					if !first {
						<-r.Context().Done()
						return
					}
				}
				catalog.ServeHTTP(w, r)
			}))
			t.Cleanup(server.Close)

			dir := t.TempDir()
			store, err := policybundle.OpenStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			bundle := bytes.ReplaceAll(releaseServeBundle(t), []byte("inst-fixture-0001"), []byte(earlier))
			if _, err := store.Activate(bundle, earlier, "org-fixture-0001", "ws-fixture-0001", time.Now().UTC()); err != nil {
				t.Fatal(err)
			}
			queue := keiruntime.HarnessAuditPath(dir)
			if err := os.MkdirAll(filepath.Dir(queue), 0o700); err != nil {
				t.Fatal(err)
			}
			unlock := holdRefresherAtStart(t, dir)
			run := startServe(t, supervisedServeConfig(server.URL, dir))
			receive(t, "the collector's identity request", asked)
			eventually(t, "the queue's owner", func() bool {
				_, err := os.Stat(queue + ".owner")
				return err == nil
			})
			unlock()
			// It asks after it has passed on the stored identity.
			receive(t, "the refresher's identity request", asked)

			parent := uuid.Must(uuid.NewV7()).String()
			t.Setenv("KEI_PARENT_INSTALLATION_ID", tc.parentInstallation)
			t.Setenv("KEI_PARENT_TRACE_SESSION_ID", parent)
			t.Setenv("KEI_PARENT_AGENT_RUN_ID", uuid.Must(uuid.NewV7()).String())
			claudeHook(t, dir, claudeRootPre)
			run.cancel()
			run.exit(t)
			recs := catalog.records("tool_use_id", "tu-root")
			if len(recs) == 0 {
				t.Fatal("the record was not sent")
			}
			for _, rec := range recs {
				if got := traceOf(t, rec).TraceSessionID; (got == parent) != tc.joined {
					t.Errorf("trace_session_id = %s, parent session %s, want joined: %v", got, parent, tc.joined)
				}
			}
		})
	}
}

// holdRefresherAtStart keeps the policy refresher from reading the stored
// identity until unlock: serve reports the trimmed session map before it starts
// its workers, and the policy store is locked there. unlock fails the test when
// serve did not report it, because then nothing was held.
func holdRefresherAtStart(t *testing.T, dir string) (unlock func()) {
	t.Helper()
	old := `{"version":1,"sessions":[{"trace_session_id":"0197f7a0-0000-7000-8000-000000000002","kind":"claude","harness_session_id":"old","source":"harness","last_used":"2020-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(filepath.Join(dir, sessionid.FileName), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "policy", "state.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Close() })
	const message = "runtime_session_map_trimmed"
	var held atomic.Bool
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	slog.SetDefault(slog.New(afterLog{slog.NewTextHandler(io.Discard, nil), message, func() {
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Error(err)
			return
		}
		held.Store(true)
	}}))
	return func() {
		t.Helper()
		if !held.Load() {
			t.Fatalf("serve did not log %q, so the refresher was not held", message)
		}
		_ = lock.Close()
	}
}

func receive[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

func TestOpenSessionMap(t *testing.T) {
	if r := openSessionMap(Config{SessionMapTTL: time.Hour}); r != nil {
		t.Fatal("a process without a state directory opened a session map")
	}
	dir := t.TempDir()
	r := openSessionMap(Config{RuntimeStateDir: dir, SessionMapTTL: time.Hour})
	if r == nil {
		t.Fatal("no session map with a state directory")
	}
	if _, err := r.Resolve(sessionid.Request{KSToken: "ks_x"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, sessionid.FileName)); err != nil {
		t.Fatalf("session map not in the state directory: %v", err)
	}
}

// TestOpenSessionMapLogsATrim: the default lifetime is 24 hours, and entries
// dropped at start are reported once, with counts.
func TestOpenSessionMapLogsATrim(t *testing.T) {
	dir := t.TempDir()
	entry := func(id string, age time.Duration) string {
		return fmt.Sprintf(`{"trace_session_id":%q,"kind":"claude","harness_session_id":%q,"source":"harness","last_used":%q}`,
			"0197f7a0-0000-7000-8000-00000000000"+id, id, time.Now().Add(-age).Format(time.RFC3339))
	}
	file := `{"version":1,"sessions":[` + entry("1", 23*time.Hour) + "," + entry("2", 25*time.Hour) + "," + entry("3", 29*24*time.Hour) + "]}"
	if err := os.WriteFile(filepath.Join(dir, sessionid.FileName), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	for range 2 {
		r := openSessionMap(Config{RuntimeStateDir: dir})
		if r == nil {
			t.Fatal("no session map")
		}
		if err := r.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(logs.String(), "runtime_session_map_trimmed"); n != 1 {
		t.Errorf("logged %d times over two starts, want once:\n%s", n, &logs)
	}
	if want := `"expired":2,"over_limit":0,"kept":1,"max_unused":"24h0m0s"`; !strings.Contains(logs.String(), want) {
		t.Errorf("log lacks %q:\n%s", want, &logs)
	}
}
