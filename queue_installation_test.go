package connectorruntime

import (
	"encoding/json"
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

// installationsPlane is a fake control plane with one installation per token.
// It files every audit record under the installation that sent it, as the real
// one does: records carry no installation of their own.
type installationsPlane struct {
	mu sync.Mutex
	// tokens maps a runtime token to its installation.
	tokens map[string]string
	// offline refuses the audit routes, so records stay queued.
	offline bool
	// holdWhoami, when set, delays whoami until it is closed.
	holdWhoami chan struct{}
	whoamis    int
	filed      map[string][]string // installation -> tool_use_ids
}

func newInstallationsPlane(t *testing.T) (*installationsPlane, string) {
	t.Helper()
	p := &installationsPlane{
		tokens: map[string]string{"kh_live_installation-a": "installation-a", "kh_live_installation-b": "installation-b"},
		filed:  map[string][]string{},
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv.URL
}

func (p *installationsPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	installation := p.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	offline, hold := p.offline, p.holdWhoami
	p.mu.Unlock()
	if installation == "" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/api/v1/runtime/whoami":
		p.set(func(p *installationsPlane) { p.whoamis++ })
		if hold != nil {
			select {
			case <-hold:
			case <-r.Context().Done():
				return
			}
		}
		_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: installation, OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
			Platform: "local", Status: "active", BindingStatus: "verified"})
	case "/api/v1/runtime:heartbeat":
		w.WriteHeader(http.StatusNoContent)
	case "/api/v1/runtime/audit:flush":
		if offline {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		var body struct {
			Records []struct {
				ToolUseID string `json:"tool_use_id"`
			} `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		p.mu.Lock()
		for _, rec := range body.Records {
			p.filed[installation] = append(p.filed[installation], rec.ToolUseID)
		}
		p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": len(body.Records)})
	case "/api/v1/runtime/harness-tool-events:batchCreate":
		if offline {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": 1})
	default:
		http.NotFound(w, r)
	}
}

func (p *installationsPlane) set(change func(*installationsPlane)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	change(p)
}

func (p *installationsPlane) filedUnder(installation string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.filed[installation]...)
}

func queueHookRecord(t *testing.T, stateDir, id string) {
	t.Helper()
	claudeHook(t, stateDir, `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"`+id+`","tool_name":"Bash","tool_input":{"command":"date"}}`)
}

// TestQueueStaysWithItsInstallation: installation A queues a record while the
// control plane refuses it, then the same state directory gets B's credential.
func TestQueueStaysWithItsInstallation(t *testing.T) {
	senders := map[string]func(t *testing.T, cfg Config) (stop func()){
		"serve": func(t *testing.T, cfg Config) func() {
			run := startServe(t, cfg)
			return func() { run.cancel(); run.exit(t) }
		},
		"heartbeat": func(t *testing.T, cfg Config) func() {
			run := startHeartbeatWithConfig(t, cfg)
			return func() { run.cancel(); run.exit(t) }
		},
		"collector": func(t *testing.T, cfg Config) func() {
			t.Setenv("KEI_RUNTIME_TOKEN", cfg.RuntimeToken)
			t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", cfg.RuntimeControlPlaneURL)
			t.Setenv("KEI_RUNTIME_STATE_DIR", cfg.RuntimeStateDir)
			runCollector(nil)
			return func() { runCollector(nil) }
		},
	}
	for name, start := range senders {
		t.Run(name, func(t *testing.T) {
			plane, url := newInstallationsPlane(t)
			dir := t.TempDir()
			cfg := supervisedServeConfig(url, dir)

			plane.set(func(p *installationsPlane) { p.offline = true })
			cfg.RuntimeToken = "kh_live_installation-a"
			queueHookRecord(t, dir, "from-a")
			stop := start(t, cfg)
			eventually(t, "A to own the queue", func() bool {
				_, err := os.Stat(filepath.Join(dir, "audit", "harness-tool.jsonl.owner"))
				return err == nil
			})
			stop()

			plane.set(func(p *installationsPlane) { p.offline = false })
			cfg.RuntimeToken = "kh_live_installation-b"
			stop = start(t, cfg)
			setAside := filepath.Join(dir, "audit", "harness-tool.jsonl.set-aside", "*-installation-a", "harness-tool.jsonl*")
			eventually(t, "A's queue to be set aside", func() bool {
				files, _ := filepath.Glob(setAside)
				return len(files) > 0 || len(plane.filedUnder("installation-b")) > 0
			})
			queueHookRecord(t, dir, "from-b")
			stop()

			if got := plane.filedUnder("installation-b"); !slices.Equal(got, []string{"from-b"}) {
				t.Errorf("filed under B: %v, want only from-b", got)
			}
			kept := ""
			files, _ := filepath.Glob(setAside)
			for _, file := range files {
				data, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				kept += string(data)
			}
			if !strings.Contains(kept, `"from-a"`) {
				t.Error("A's record is not in the set-aside queue")
			}
		})
	}
}

const policyOfA = `{"state":"active","highest_bundle_version":3,"audience":{"installation_id":"installation-a","org_id":"org-1","workspace_id":"workspace-1"}}`

func writePolicyState(t *testing.T, stateDir, state string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(stateDir, "policy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "policy", "state.json"), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestOldQueueOfAnotherInstallation: an older release left a queue without an
// owner. The policy it synced names installation A, and B syncs its own policy
// before its first send. The owner must be read before that.
func TestOldQueueOfAnotherInstallation(t *testing.T) {
	for _, tt := range []struct {
		name, state string
		want        []string // filed under B
	}{
		{"policy names A", policyOfA, nil},
		{"A was revoked", `{"state":"revoked","highest_bundle_version":3,"audience":{"installation_id":"installation-a","org_id":"org-1","workspace_id":"workspace-1"}}`, nil},
		{"policy names B", `{"state":"active","highest_bundle_version":3,"audience":{"installation_id":"installation-b","org_id":"org-1","workspace_id":"workspace-1"}}`, []string{"old"}},
		{"no policy", "", []string{"old"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			plane, url := newInstallationsPlane(t)
			dir := t.TempDir()
			queueHookRecord(t, dir, "old")
			if tt.state != "" {
				writePolicyState(t, dir, tt.state)
			}
			cfg := supervisedServeConfig(url, dir)
			cfg.RuntimeToken = "kh_live_installation-b"
			run := startServe(t, cfg)
			eventually(t, "the queue to be sent or set aside", func() bool {
				entries, _ := os.ReadDir(filepath.Join(dir, "audit", "harness-tool.jsonl.set-aside"))
				return len(entries) > 0 || len(plane.filedUnder("installation-b")) > 0
			})
			run.cancel()
			run.exit(t)
			if got := plane.filedUnder("installation-b"); !slices.Equal(got, tt.want) {
				t.Errorf("filed under B: %v, want %v", got, tt.want)
			}
		})
	}
}

// TestNothingIsSentBeforeTheInstallationIsKnown: whoami does not answer, so
// neither the first send nor the last one at shutdown happens. serve starts with
// the identity on disk, which is still A's: that is not an answer.
func TestNothingIsSentBeforeTheInstallationIsKnown(t *testing.T) {
	plane, url := newInstallationsPlane(t)
	hold := make(chan struct{})
	defer close(hold)
	plane.set(func(p *installationsPlane) { p.holdWhoami = hold })
	dir := t.TempDir()
	queueHookRecord(t, dir, "early")
	writePolicyState(t, dir, policyOfA)
	cfg := supervisedServeConfig(url, dir)
	cfg.RuntimeToken = "kh_live_installation-b"
	run := startServe(t, cfg)
	eventually(t, "whoami to be asked", func() bool {
		plane.mu.Lock()
		defer plane.mu.Unlock()
		return plane.whoamis >= 2 // the policy refresher and the queue
	})
	time.Sleep(200 * time.Millisecond)
	run.cancel()
	run.exit(t)
	if got := plane.filedUnder("installation-b"); len(got) > 0 {
		t.Errorf("sent before whoami answered: %v", got)
	}
}
