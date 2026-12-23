package connectorruntime

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/statecleanup"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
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
	// loseAnswer files the next audit records but never answers, so the sender
	// cannot know that they arrived.
	loseAnswer bool
	whoamis    int
	sends      int
	filed      map[string][]string // installation -> tool_use_ids
	// seen holds the records of each installation. The runtime sends a record
	// again when it got no answer, for example because it was stopped. Like the
	// real control plane, the fake files such a repeat once. A record with any
	// difference is another record.
	seen map[string]bool
}

func newInstallationsPlane(t *testing.T) (*installationsPlane, string) {
	t.Helper()
	p := &installationsPlane{
		tokens: map[string]string{"kh_live_installation-a": "installation-a", "kh_live_installation-b": "installation-b"},
		filed:  map[string][]string{},
		seen:   map[string]bool{},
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
			Records []json.RawMessage `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		p.mu.Lock()
		for _, raw := range body.Records {
			key := installation + string(raw)
			if p.seen[key] {
				continue
			}
			p.seen[key] = true
			var rec struct {
				ToolUseID string `json:"tool_use_id"`
			}
			_ = json.Unmarshal(raw, &rec)
			p.filed[installation] = append(p.filed[installation], rec.ToolUseID)
		}
		p.sends++
		lose := p.loseAnswer
		p.loseAnswer = false
		p.mu.Unlock()
		if lose {
			<-r.Context().Done()
			return
		}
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
			cfg.FinalFlushTimeout = time.Second // offline, it tries that long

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

// TestRecordSentAgainAtShutdown: serve is stopped before it hears that its
// record arrived, so it sends the record once more. That is one record.
func TestRecordSentAgainAtShutdown(t *testing.T) {
	plane, url := newInstallationsPlane(t)
	plane.set(func(p *installationsPlane) { p.loseAnswer = true })
	dir := t.TempDir()
	queueHookRecord(t, dir, "old")
	cfg := supervisedServeConfig(url, dir)
	cfg.RuntimeToken = "kh_live_installation-b"
	run := startServe(t, cfg)
	eventually(t, "the first send", func() bool { return len(plane.filedUnder("installation-b")) > 0 })
	run.cancel()
	run.exit(t)
	if got := plane.filedUnder("installation-b"); !slices.Equal(got, []string{"old"}) {
		t.Errorf("filed under B: %v, want one record", got)
	}
	if plane.sends != 2 {
		t.Errorf("%d sends, want 2: the record was not sent again", plane.sends)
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
	cfg.FinalFlushTimeout = time.Second // it tries that long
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

// TestServeAnswersWhileTheQueueIsLocked: a stopped hook holds the queue's lock.
// serve still answers, and sends nothing until the lock is free and the owner
// is settled. By then the policy on disk names B.
func TestServeAnswersWhileTheQueueIsLocked(t *testing.T) {
	plane, url := newInstallationsPlane(t)
	dir := t.TempDir()
	queueHookRecord(t, dir, "from-a")
	writePolicyState(t, dir, policyOfA)
	lock, err := os.OpenFile(filepath.Join(dir, "audit", "harness-tool.jsonl.lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	cfg := supervisedServeConfig(url, dir)
	cfg.RuntimeToken = "kh_live_installation-b"
	run := startServe(t, cfg)
	answered := func() bool {
		resp, err := run.client().Get("http://localhost/readyz")
		if err != nil {
			return false
		}
		resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}
	for deadline := time.Now().Add(3 * time.Second); !answered(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Error("serve does not answer while the queue is locked")
			break
		}
	}
	writePolicyState(t, dir, strings.Replace(policyOfA, "installation-a", "installation-b", 1))
	time.Sleep(200 * time.Millisecond)
	if got := plane.filedUnder("installation-b"); len(got) > 0 {
		t.Errorf("sent while the queue was locked: %v", got)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	eventually(t, "A's queue to be set aside", func() bool {
		entries, _ := os.ReadDir(filepath.Join(dir, "audit", "harness-tool.jsonl.set-aside"))
		return len(entries) > 0
	})
	run.cancel()
	run.exit(t)
	if got := plane.filedUnder("installation-b"); len(got) > 0 {
		t.Errorf("filed under B: %v", got)
	}
}

// TestCommandsRecordTheOwnerBeforeTheyReplaceThePolicy: both run before serve,
// and the policy they replace is what names the old queue's installation.
func TestCommandsRecordTheOwnerBeforeTheyReplaceThePolicy(t *testing.T) {
	for name, command := range map[string]func(Config){
		"runtime bootstrap": func(cfg Config) { runRuntimeBootstrap(nil, io.Discard, io.Discard, cfg, NewRuntimeClient) },
		"policy sync":       func(Config) { runPolicy([]string{"sync"}) },
	} {
		t.Run(name, func(t *testing.T) {
			_, url := newInstallationsPlane(t)
			dir := t.TempDir()
			queueHookRecord(t, dir, "from-a")
			writePolicyState(t, dir, policyOfA)
			t.Setenv("KEI_RUNTIME_TOKEN", "kh_live_installation-b")
			t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", url)
			t.Setenv("KEI_RUNTIME_STATE_DIR", dir)
			command(configFromEnv())
			data, _ := os.ReadFile(filepath.Join(dir, "audit", "harness-tool.jsonl.owner"))
			if !strings.Contains(string(data), "installation-a") {
				t.Errorf("owner = %q, want installation-a", data)
			}
		})
	}
}

// TestInstallationSwappedWhileRunning: the token stays, its installation
// changes. The heartbeat service asks again before each send.
func TestInstallationSwappedWhileRunning(t *testing.T) {
	plane, url := newInstallationsPlane(t)
	dir := t.TempDir()
	cfg := supervisedServeConfig(url, dir)
	cfg.RuntimeToken = "kh_live_installation-a"
	queueHookRecord(t, dir, "first")
	heartbeat := &keiruntime.HeartbeatLoop{}
	stop := startHeartbeatCollector(t.Context(), cfg, heartbeatStateDir{}, &RuntimeIdentity{ID: "installation-a"}, heartbeat)
	eventually(t, "the first record", func() bool { return len(plane.filedUnder("installation-a")) == 1 })
	queueHookRecord(t, dir, "second")
	plane.set(func(p *installationsPlane) { p.tokens["kh_live_installation-a"] = "installation-b" })
	stop() // makes one more send
	if got := plane.filedUnder("installation-b"); len(got) > 0 {
		t.Errorf("filed under B: %v", got)
	}
}

// TestCleanerLeavesTheQueueAlone: the state cleaner removes an
// old temp file, but nothing of the audit folder, however old: not the queue's
// owner, not a set-aside queue, not a record that waits.
func TestCleanerLeavesTheQueueAlone(t *testing.T) {
	plane, url := newInstallationsPlane(t)
	dir := t.TempDir()
	queueHookRecord(t, dir, "from-a")
	writePolicyState(t, dir, policyOfA)
	cfg := supervisedServeConfig(url, dir)
	cfg.RuntimeToken = "kh_live_installation-b"
	audit := filepath.Join(dir, "audit")
	run := startServe(t, cfg)
	eventually(t, "A's queue to be set aside", func() bool {
		data, _ := os.ReadFile(filepath.Join(audit, "harness-tool.jsonl.owner"))
		return strings.Contains(string(data), "installation-b")
	})
	run.cancel()
	run.exit(t)

	plane.set(func(p *installationsPlane) { p.offline = true })
	queueHookRecord(t, dir, "from-b")
	leftover := filepath.Join(dir, "claude-decisions.tmp-1")
	if err := os.WriteFile(leftover, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-90 * 24 * time.Hour)
	before := map[string]bool{}
	if err := filepath.WalkDir(audit, func(path string, _ os.DirEntry, err error) error {
		before[path] = true
		return errors.Join(err, os.Chtimes(path, old, old))
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(leftover, old, old); err != nil {
		t.Fatal(err)
	}

	stop := statecleanup.Start(t.Context(), dir)
	eventually(t, "the old temp file to go", func() bool {
		_, err := os.Stat(leftover)
		return os.IsNotExist(err)
	})
	time.Sleep(100 * time.Millisecond) // the rest of the sweep
	stop()
	setAside := 0
	for path := range before {
		if _, err := os.Stat(path); err != nil {
			t.Errorf("the cleaner removed %s", path)
		}
		if strings.Contains(path, "-installation-a"+string(filepath.Separator)) {
			setAside++
		}
	}
	if setAside == 0 || !before[filepath.Join(audit, "harness-tool.jsonl.owner")] {
		t.Errorf("nothing to protect: %v", before)
	}
}
