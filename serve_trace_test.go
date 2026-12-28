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
	"syscall"
	"testing"
	"time"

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
	old := `{"version":1,"sessions":[{"trace_session_id":"0197f7a0-0000-7000-8000-000000000002","kind":"claude","harness_session_id":"old","source":"harness","last_used":"2020-01-01T00:00:00Z"}]}`
	for path, data := range map[string]string{cfg.AuditPath: harnessToolLine + "\n", filepath.Join(dir, sessionid.FileName): old} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	// The refresher reads the stored identity only after the collector has used
	// its answer: serve reports the trimmed session map before it starts its
	// workers, and the store is locked there.
	lock, err := os.OpenFile(filepath.Join(dir, "policy", "state.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	before := slog.Default()
	t.Cleanup(func() { slog.SetDefault(before) })
	slog.SetDefault(slog.New(afterLog{slog.NewTextHandler(io.Discard, nil), "runtime_session_map_trimmed", func() {
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Error(err)
		}
	}}))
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
	_ = lock.Close()
	receive(t, "the refresher's identity request", asked)
	wantTrace("after the stored identity", true)
	answers <- answer{"ws-fixture-0001", nil}
	receive(t, "the policy sync", synced)
	wantTrace("after the refresher's answer without features", false)
	activate("ws-new")
	answers <- answer{"ws-new", named}
	wantTrace("after the answer for the moved workspace", true)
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
