package connectorruntime

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// drainPlane is a control plane that knows trace references.
type drainPlane struct {
	mu    sync.Mutex
	delay time.Duration              // of audit:flush
	hold  bool                       // whoami never answers
	down  int                        // audit:flush requests to answer with 503
	filed map[string]json.RawMessage // tool_use_id -> trace of the first copy
}

func newDrainPlane(t *testing.T) (*drainPlane, string) {
	t.Helper()
	p := &drainPlane{filed: map[string]json.RawMessage{}}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv.URL
}

func (p *drainPlane) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/api/v1/runtime/whoami":
		p.mu.Lock()
		hold := p.hold
		p.mu.Unlock()
		if hold {
			<-r.Context().Done()
			return
		}
		_ = json.NewEncoder(w).Encode(RuntimeIdentity{ID: "installation-a", OrgID: "org-1", WorkspaceID: strPtr("workspace-1"),
			Platform: "local", Status: "active", BindingStatus: "verified", ContractFeatures: []string{keiruntime.FeatureTraceRefV1}})
	case "/api/v1/runtime/audit:flush":
		var body struct {
			Records []struct {
				ToolUseID string          `json:"tool_use_id"`
				Trace     json.RawMessage `json:"trace"`
			} `json:"records"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		p.mu.Lock()
		delay, down := p.delay, p.down > 0
		p.down--
		p.mu.Unlock()
		if down {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		time.Sleep(delay)
		p.mu.Lock()
		for _, rec := range body.Records {
			if _, ok := p.filed[rec.ToolUseID]; !ok {
				p.filed[rec.ToolUseID] = rec.Trace
			}
		}
		p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": len(body.Records)})
	case "/api/v1/runtime/harness-tool-events:batchCreate":
		_ = json.NewEncoder(w).Encode(map[string]int{"upserted": 1})
	case "/api/v1/runtime:heartbeat":
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (p *drainPlane) ids() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	ids := []string{}
	for id := range p.filed {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return ids
}

func drainEnv(t *testing.T, url string) (stateDir string) {
	t.Helper()
	stateDir = t.TempDir()
	t.Setenv("KEI_RUNTIME_TOKEN", "kh_live_installation-a")
	t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", url)
	t.Setenv("KEI_RUNTIME_STATE_DIR", stateDir)
	return stateDir
}

func drain(args ...string) (code int, out string, took time.Duration) {
	start := time.Now()
	out = captureStdout(func() { code = runCollector(append([]string{"--drain"}, args...)) })
	return code, out, time.Since(start)
}

func wantDrain(t *testing.T, code int, out string, wantCode int, lines ...string) {
	t.Helper()
	if code != wantCode {
		t.Errorf("exit %d, want %d", code, wantCode)
	}
	for _, line := range lines {
		if !strings.Contains(out, line) {
			t.Errorf("output lacks %q", line)
		}
	}
	if t.Failed() {
		t.Fatalf("output:\n%s", out)
	}
}

func TestDrainSendsEveryQueue(t *testing.T) {
	plane, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	queueHookRecord(t, dir, "default-queue")
	other := filepath.Join(t.TempDir(), "audit.jsonl")
	otherDir := t.TempDir()
	queueHookRecord(t, otherDir, "configured-queue")
	if err := os.Rename(filepath.Join(otherDir, "audit", "harness-tool.jsonl"), other); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KEI_PROXY_AUDIT", other)

	code, out, _ := drain()
	wantDrain(t, code, out, 0, other+": 0 records left", "harness-tool.jsonl: 0 records left")
	if got := plane.ids(); !slices.Equal(got, []string{"configured-queue", "default-queue"}) {
		t.Errorf("arrived: %v", got)
	}
}

func TestDrainWithNothingQueued(t *testing.T) {
	_, url := newDrainPlane(t)
	drainEnv(t, url)
	code, out, _ := drain()
	wantDrain(t, code, out, 0, "0 records left")
}

func TestDrainUnreachable(t *testing.T) {
	dir := drainEnv(t, "http://127.0.0.1:1")
	for i := range 7 {
		queueHookRecord(t, dir, fmt.Sprintf("r%d", i))
	}
	for range 2 { // the number stays exact when it runs again
		code, out, took := drain("--drain-timeout", "1500ms")
		wantDrain(t, code, out, 1, "7 records left", "7 not sent", "connection refused")
		if took > 2*time.Second {
			t.Errorf("took %s with a limit of 1.5s", took)
		}
	}
}

// TestDrainHangingControlPlane: a server that never answers must not hide why.
func TestDrainHangingControlPlane(t *testing.T) {
	for _, hold := range []bool{false, true} {
		plane, url := newDrainPlane(t)
		plane.delay, plane.hold = 3*time.Second, hold
		dir := drainEnv(t, url)
		queueHookRecord(t, dir, "a")
		code, out, took := drain("--drain-timeout", "1s")
		wantDrain(t, code, out, 1, "1 records left", "time limit")
		if took > 1500*time.Millisecond {
			t.Errorf("whoami hangs %v: took %s with a limit of 1s", hold, took)
		}
	}
}

// TestDrainTriesAgain: an outage that ends within the limit costs nothing, and a
// later hang does not hide the control plane's last answer.
func TestDrainTriesAgain(t *testing.T) {
	plane, url := newDrainPlane(t)
	plane.down = 1
	dir := drainEnv(t, url)
	queueHookRecord(t, dir, "a")
	code, out, _ := drain()
	wantDrain(t, code, out, 0, "0 records left")

	plane.mu.Lock()
	plane.down, plane.delay = 1, 3*time.Second
	plane.mu.Unlock()
	queueHookRecord(t, dir, "b")
	code, out, _ = drain("--drain-timeout", "2s")
	wantDrain(t, code, out, 1, "1 records left", "503")
}

func TestDrainCountsUnsentAndSetAside(t *testing.T) {
	_, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	queueHookRecord(t, dir, "sent")
	queue := filepath.Join(dir, "audit", "harness-tool.jsonl")
	if err := os.WriteFile(queue+".unsent", []byte(`{"reason":"too_large","record":{}}
{"reason":"too_large","record":{}}
{"reason":"ciphertext_not_sent","record":{}}
{"reason":"tru`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	aside := filepath.Join(queue+".set-aside", "20261201T000000Z-installation-b")
	if err := os.MkdirAll(aside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aside, "harness-tool.jsonl.0000000001"), []byte("{}\n{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(aside, "harness-tool.jsonl.state"), []byte(`{"segment":1,"lines_sent":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before := readTree(t, aside)
	code, out, _ := drain()
	wantDrain(t, code, out, 1, "6 records left", "2 in .unsent: too_large", "1 in .unsent: ciphertext_not_sent",
		"1 in .unsent: unreadable", "2 set aside")
	if after := readTree(t, aside); len(after) != len(before) {
		t.Errorf("the set-aside queue changed: %d files, had %d", len(after), len(before))
	}
}

func TestDrainQueueLockHeld(t *testing.T) {
	_, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	queueHookRecord(t, dir, "a")
	lock, err := os.OpenFile(filepath.Join(dir, "audit", "harness-tool.jsonl.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	code, out, took := drain("--drain-timeout", "1s")
	wantDrain(t, code, out, 1, "1 records left", "lock")
	if took > 1500*time.Millisecond {
		t.Errorf("took %s with a limit of 1s", took)
	}
}

// TestDrainBesideServe: records that hooks write meanwhile arrive too, and a
// known conversation keeps the trace serve gave it.
func TestDrainBesideServe(t *testing.T) {
	plane, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	sessions, err := sessionid.Open(dir, time.Hour, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	known, err := sessions.Resolve(sessionid.Request{HarnessKind: "claude", HarnessSessionID: "s"})
	if err != nil {
		t.Fatal(err)
	}
	want := known.TraceSessionID.String()
	if err := sessions.Close(); err != nil {
		t.Fatal(err)
	}
	run := startServe(t, supervisedServeConfig(url, dir))
	stopServe := sync.OnceFunc(func() { run.cancel(); run.exit(t) })
	defer stopServe()

	var ids []string
	for i := range 20 {
		ids = append(ids, fmt.Sprintf("r%02d", i))
		queueHookRecord(t, dir, ids[i])
	}
	code, out, _ := drain()
	wantDrain(t, code, out, 0, "0 records left")
	if got := plane.ids(); !slices.Equal(got, ids) {
		t.Errorf("arrived: %v", got)
	}
	plane.mu.Lock()
	defer plane.mu.Unlock()
	for id, trace := range plane.filed {
		if !strings.Contains(string(trace), want) {
			t.Errorf("%s has trace %s, want session %s", id, trace, want)
		}
	}
}

func TestDrainFlags(t *testing.T) {
	_, url := newDrainPlane(t)
	drainEnv(t, url)
	for _, args := range [][]string{{"--poll"}, {"--drain-timeout", "0s"}, {"--drain-timeout", "-1s"}} {
		if code, _, _ := drain(args...); code != 1 {
			t.Errorf("--drain %v: exit %d, want 1", args, code)
		}
	}
}

// TestDrainKilledInTheMiddle runs the real binary, kills it, and runs it again.
func TestDrainKilledInTheMiddle(t *testing.T) {
	plane, url := newDrainPlane(t)
	plane.delay = 20 * time.Millisecond
	p := newProxyProcess(t, formalProxyBinary(t), url, filepath.Join(t.TempDir(), "s.sock"))
	var ids []string
	for i := range 20 {
		ids = append(ids, fmt.Sprintf("r%02d", i))
		queueHookRecord(t, p.stateDir(), ids[i])
	}
	cmd := exec.Command(p.binary, "collector", "--drain", "--batch-size", "1")
	cmd.Env = p.env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a few records to arrive", func() bool { return len(plane.ids()) >= 3 })
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	if n := len(plane.ids()); n >= len(ids) {
		t.Fatalf("all %d records had arrived before the kill", n)
	}
	code, stdout, stderr := p.run(t, "", "collector", "--drain")
	if code != 0 || !strings.Contains(stdout, "0 records left") {
		t.Fatalf("exit %d: %s%s", code, stdout, stderr)
	}
	if got := plane.ids(); !slices.Equal(got, ids) {
		t.Errorf("arrived: %v", got)
	}
}

// TestDrainStopSignal: a stop signal ends it early, with the same report.
func TestDrainStopSignal(t *testing.T) {
	p := newProxyProcess(t, formalProxyBinary(t), "http://127.0.0.1:1", filepath.Join(t.TempDir(), "s.sock"))
	queueHookRecord(t, p.stateDir(), "a")
	cmd := exec.Command(p.binary, "collector", "--drain", "--drain-timeout", "1m")
	cmd.Env = p.env
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(700 * time.Millisecond)
	start := time.Now()
	_ = cmd.Process.Signal(syscall.SIGTERM)
	_ = cmd.Wait()
	if code := cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(out.String(), "1 records left") || time.Since(start) > 3*time.Second {
		t.Errorf("exit %d after %s: %s", code, time.Since(start), out.String())
	}
}

func TestFinalFlushTimeoutSetting(t *testing.T) {
	for value, want := range map[string]struct {
		d   time.Duration
		bad bool
	}{
		"":      {5 * time.Second, false},
		"25s":   {25 * time.Second, false},
		"100ms": {100 * time.Millisecond, false},
		"5m":    {5 * time.Minute, false},
		"5m1s":  {5 * time.Minute, true},
		"0":     {5 * time.Second, true},
		"-1s":   {5 * time.Second, true},
		"25":    {5 * time.Second, true},
		"soon":  {5 * time.Second, true},
	} {
		t.Setenv("KEI_AUDIT_FINAL_FLUSH_TIMEOUT", value)
		d, err := finalFlushTimeoutFromEnv()
		if d != want.d || (err != nil) != want.bad {
			t.Errorf("%q: %s, %v; want %s, error %v", value, d, err, want.d, want.bad)
		}
		if got := configFromEnv().FinalFlushTimeout; got != want.d {
			t.Errorf("%q: config has %s", value, got)
		}
	}
}

// TestServeFinalFlushLimit: serve gives a slow control plane as long as the
// setting allows, and no longer.
func TestServeFinalFlushLimit(t *testing.T) {
	for _, tc := range []struct {
		limit   time.Duration
		arrives bool
	}{{300 * time.Millisecond, false}, {4 * time.Second, true}} {
		plane, url := newDrainPlane(t)
		dir := drainEnv(t, url)
		cfg := supervisedServeConfig(url, dir)
		cfg.FinalFlushTimeout = tc.limit
		run := startServe(t, cfg)
		time.Sleep(300 * time.Millisecond)
		plane.mu.Lock()
		plane.delay = 1200 * time.Millisecond
		plane.mu.Unlock()
		queueHookRecord(t, dir, "last")
		start := time.Now()
		run.cancel()
		run.exit(t)
		took := time.Since(start)
		if tc.arrives != (took > time.Second) {
			t.Errorf("limit %s: stopped after %s", tc.limit, took)
		}
		if tc.arrives && !slices.Equal(plane.ids(), []string{"last"}) {
			t.Errorf("limit %s: arrived %v", tc.limit, plane.ids())
		}
	}
}
