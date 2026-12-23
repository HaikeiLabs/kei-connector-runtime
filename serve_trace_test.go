package connectorruntime

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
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
