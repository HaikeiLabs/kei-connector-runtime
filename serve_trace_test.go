package connectorruntime

import (
	"context"
	"os"
	"path/filepath"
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
		done <- serveHeartbeat(cfg, featureAdvertisingClient{features: []string{keiruntime.FeatureTraceRefV1}}, func() *keiruntime.Identity { return nil }, &features)(ctx)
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

func TestOpenServeSessionMap(t *testing.T) {
	if r := openServeSessionMap(Config{SessionMapTTL: time.Hour}); r != nil {
		t.Fatal("a daemon without a state directory opened a session map")
	}
	dir := t.TempDir()
	r := openServeSessionMap(Config{RuntimeStateDir: dir, SessionMapTTL: time.Hour})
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
