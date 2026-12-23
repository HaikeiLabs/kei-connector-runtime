package connectorruntime

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// oldTempFile leaves a temp file a killed hook would, two hours old.
func oldTempFile(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "claude-decisions.tmp-123")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	return path
}

func gone(path string) bool {
	_, err := os.Stat(path)
	return os.IsNotExist(err)
}

// TestStateDirOwnerCleansIt: serve and a heartbeat that owns the directory
// both clean it.
func TestStateDirOwnerCleansIt(t *testing.T) {
	start := map[string]func(*testing.T, Config) func(*testing.T) int{
		"serve": func(t *testing.T, cfg Config) func(*testing.T) int {
			r := startServe(t, cfg)
			return func(t *testing.T) int { r.cancel(); return r.exit(t) }
		},
		"heartbeat": func(t *testing.T, cfg Config) func(*testing.T) int {
			r := startHeartbeatWithConfig(t, cfg)
			return func(t *testing.T) int { r.cancel(); return r.exit(t) }
		},
	}
	for name, run := range start {
		t.Run(name, func(t *testing.T) {
			_, server := newFakeControlPlane(t)
			cfg := supervisedServeConfig(server.URL, t.TempDir())
			leftover := oldTempFile(t, cfg.RuntimeStateDir)
			stop := run(t, cfg)
			eventually(t, "the old temp file to go", func() bool { return gone(leftover) })
			if code := stop(t); code != 0 {
				t.Errorf("exit = %d", code)
			}
		})
	}
}

// TestSecondProcessDoesNotClean: a heartbeat refused because another process
// owns the directory removes nothing from it.
func TestSecondProcessDoesNotClean(t *testing.T) {
	_, server := newFakeControlPlane(t)
	cfg := supervisedServeConfig(server.URL, t.TempDir())
	release, err := keiruntime.ClaimStateDir(cfg.RuntimeStateDir)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	leftover := oldTempFile(t, cfg.RuntimeStateDir)
	if code := startHeartbeatWithConfig(t, cfg).exit(t); code == heartbeatExitOK {
		t.Error("the heartbeat was not refused")
	}
	if code := startServe(t, cfg).exit(t); code != 1 {
		t.Errorf("serve exit = %d, want 1", code)
	}
	if gone(leftover) {
		t.Error("a process that does not own the directory cleaned it")
	}
}

// TestHeartbeatWithoutTheClaimDoesNotClean: a heartbeat whose claim failed
// keeps running, but the directory is not its own.
func TestHeartbeatWithoutTheClaimDoesNotClean(t *testing.T) {
	dir := t.TempDir()
	leftover := oldTempFile(t, dir)
	stop := heartbeatStateDir{}.startCleaner(t.Context(), dir)
	time.Sleep(200 * time.Millisecond) // a sweep takes well under this
	stop()
	if gone(leftover) {
		t.Error("cleaned a directory this process did not claim")
	}
	defer heartbeatStateDir{claimed: true}.startCleaner(t.Context(), dir)()
	eventually(t, "the claimed directory to be cleaned", func() bool { return gone(leftover) })
}
