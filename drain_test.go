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
	"strconv"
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
	mu         sync.Mutex
	whoamis    int
	lateWhoami time.Duration              // of heartbeats and every whoami but the first
	delay      time.Duration              // of audit:flush
	hold       bool                       // whoami never answers
	down       int                        // audit:flush requests to answer with 503
	filed      map[string]json.RawMessage // tool_use_id -> trace of the first copy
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
		hold, late := p.hold, p.lateWhoami
		if p.whoamis++; p.whoamis == 1 {
			late = 0
		}
		p.mu.Unlock()
		time.Sleep(late)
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
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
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
		p.mu.Lock()
		late := p.lateWhoami
		p.mu.Unlock()
		time.Sleep(late)
		// As the catalog does for a runtime that accepts JSON. A 204 would mean
		// an old catalog without the trace fields.
		_ = json.NewEncoder(w).Encode(keiruntime.HeartbeatResponse{ContractFeatures: []string{keiruntime.FeatureTraceRefV1}})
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

// TestDrainWithNothingQueued: a state directory without a queue is an instance
// that recorded nothing yet.
func TestDrainWithNothingQueued(t *testing.T) {
	_, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	code, out, _ := drain()
	queue := filepath.Join(dir, "audit", "harness-tool.jsonl")
	wantDrain(t, code, out, 0, queue+": no queue here yet")

	// The directory alone is no queue, and neither is what a first drain adds.
	if err := os.Mkdir(filepath.Dir(queue), 0o700); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		code, out, _ = drain()
		wantDrain(t, code, out, 0, queue+": no queue here yet")
	}

	queueHookRecord(t, dir, "a")
	for range 2 {
		code, out, _ = drain()
		wantDrain(t, code, out, 0, queue+": 0 records left")
	}
}

// TestDrainReportsASkippedLine: with a line that a crash cut short, or a record
// of a newer release, not everything is sent.
func TestDrainReportsASkippedLine(t *testing.T) {
	for reason, line := range map[string]string{
		"unreadable":    `{"event_class":"harness_tool","tool_us`,
		"unknown_class": `{"event_class":"newer"}` + "\n",
	} {
		t.Run(reason, func(t *testing.T) {
			_, url := newDrainPlane(t)
			dir := drainEnv(t, url)
			queueHookRecord(t, dir, "sent")
			f, err := os.OpenFile(filepath.Join(dir, "audit", "harness-tool.jsonl"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteString(line); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
			code, out, _ := drain()
			wantDrain(t, code, out, 1, "1 records left", "1 set aside in this run: "+reason)
			code, out, _ = drain()
			wantDrain(t, code, out, 3, "0 records left", "1 set aside earlier: "+reason)
		})
	}
}

// TestDrainQueueNotFound: a wrong path or a volume that is not mounted is no
// empty queue, and looking for it creates nothing.
func TestDrainQueueNotFound(t *testing.T) {
	_, url := newDrainPlane(t)
	missing := filepath.Join(t.TempDir(), "missing")
	for name, set := range map[string]func(dir string) (args []string){
		"state directory": func(string) []string { t.Setenv("KEI_RUNTIME_STATE_DIR", missing); return nil },
		"configured directory": func(string) []string {
			t.Setenv("KEI_PROXY_AUDIT", filepath.Join(missing, "audit.jsonl"))
			return nil
		},
		"named directory": func(string) []string { return []string{"--jsonl", filepath.Join(missing, "audit.jsonl")} },
		"named file":      func(dir string) []string { return []string{"--jsonl", filepath.Join(dir, "audit", "typo.jsonl")} },
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KEI_PROXY_AUDIT", "")
			dir := drainEnv(t, url)
			queueHookRecord(t, dir, "a")
			code, out, _ := drain(set(dir)...)
			wantDrain(t, code, out, 1, "not found")
			if _, err := os.Stat(missing); err == nil {
				t.Error("drain created the directory")
			}
		})
	}
}

// TestDrainCannotRead: a number that cannot be read is not 0, and one that can
// be read without the lock is still given.
func TestDrainCannotRead(t *testing.T) {
	for _, broken := range []string{"queue", "lock"} {
		t.Run(broken, func(t *testing.T) {
			dir := drainEnv(t, "http://127.0.0.1:1")
			queueHookRecord(t, dir, "a")
			queue := filepath.Join(dir, "audit", "harness-tool.jsonl")
			path, want := queue+".0000000001", "unknown"
			if broken == "lock" {
				path, want = queue+".lock", "1 records left"
				if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			if broken == "lock" {
				// Nobody can create a file behind this link, root neither.
				if err := os.Symlink(filepath.Join(dir, "missing", "lock"), path); err != nil {
					t.Fatal(err)
				}
			} else {
				// Nor read a directory as a file.
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(queue); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(queue, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			code, out, _ := drain("--drain-timeout", "1s")
			wantDrain(t, code, out, 1, want)
			if strings.Contains(out, ": 0 records left") {
				t.Errorf("output:\n%s", out)
			}
		})
	}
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

// TestDrainExitCodes: 1 means that this run left something, 3 that only earlier
// runs did. A record that arrived without its ciphertext is not left.
func TestDrainExitCodes(t *testing.T) {
	_, url := newDrainPlane(t)
	dir := drainEnv(t, url)
	queue := filepath.Join(dir, "audit", "harness-tool.jsonl")
	queueHookRecord(t, dir, "sent")
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	write(queue+".unsent", `{"reason":"ciphertext_not_sent","record":{}}`+"\n")
	code, out, _ := drain()
	wantDrain(t, code, out, 0, "0 records left", "1 sent without their ciphertext")

	write(queue, `{"event_class":"harness_tool","harness_kind":"claude","tool_use_id":"bad","phase":"pre","tool":"Bash","native_decision":"allow","args_digest":"hmac-sha256:abc","observed_at":"yesterday"}`+"\n")
	code, out, _ = drain()
	wantDrain(t, code, out, 1, "1 records left", "1 set aside in this run: malformed")
	code, out, _ = drain()
	wantDrain(t, code, out, 3, "0 records left", "1 set aside earlier: malformed")

	aside := filepath.Join(queue+".set-aside", "20261201T000000Z-installation-b")
	write(filepath.Join(aside, "harness-tool.jsonl.0000000001"), "{}\n{}\n{}\n")
	write(filepath.Join(aside, "harness-tool.jsonl.state"), `{"segment":1,"lines_sent":1}`)
	write(queue+".unsent", `{"reason":"tru`+"\n")
	before := readTree(t, aside)
	code, out, _ = drain()
	wantDrain(t, code, out, 3, "0 records left", "1 set aside earlier: malformed", "1 set aside earlier: unreadable",
		"2 set aside earlier: belongs to another installation")
	if after := readTree(t, aside); len(after) != len(before) {
		t.Errorf("the set-aside queue changed: %d files, had %d", len(after), len(before))
	}

	write(queue, `{"event_class":"harness_tool","harness_kind":"claude","tool_use_id":"bad2","phase":"pre","tool":"Bash","native_decision":"allow","args_digest":"hmac-sha256:abc","observed_at":"yesterday"}`+"\n")
	code, out, _ = drain()
	wantDrain(t, code, out, 1, "1 records left", "1 set aside in this run: malformed", "1 set aside earlier: malformed")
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

// TestServeStampsItsFirstRecords: serve asks for its identity in two places. The
// answer that lets the queue go must bring the trace feature with it, whichever
// comes first.
func TestServeStampsItsFirstRecords(t *testing.T) {
	for i := range 6 {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			plane, url := newDrainPlane(t)
			plane.lateWhoami = 500 * time.Millisecond
			dir := drainEnv(t, url)
			queueHookRecord(t, dir, "a")
			run := startServe(t, supervisedServeConfig(url, dir))
			defer func() { run.cancel(); run.exit(t) }()
			for deadline := time.Now().Add(5 * time.Second); len(plane.ids()) == 0; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("nothing arrived")
				}
			}
			plane.mu.Lock()
			defer plane.mu.Unlock()
			if trace := string(plane.filed["a"]); !strings.Contains(trace, "session_id") {
				t.Errorf("the first record has trace %s", trace)
			}
		})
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

// TestServeFinalFlushUsesItsLimit: an outage or a slow answer within the limit
// costs nothing.
func TestServeFinalFlushUsesItsLimit(t *testing.T) {
	for name, tc := range map[string]struct {
		down  int
		delay time.Duration
	}{
		"outage":                         {down: 3},
		"answer slower than the default": {delay: 5500 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			plane, url := newDrainPlane(t)
			dir := drainEnv(t, url)
			cfg := supervisedServeConfig(url, dir)
			cfg.FinalFlushTimeout = 9 * time.Second
			run := startServe(t, cfg)
			time.Sleep(300 * time.Millisecond)
			plane.mu.Lock()
			plane.down, plane.delay = tc.down, tc.delay
			plane.mu.Unlock()
			queueHookRecord(t, dir, "last")
			run.cancel()
			stopped(t, run)
			if got := plane.ids(); !slices.Equal(got, []string{"last"}) {
				t.Errorf("arrived: %v", got)
			}
		})
	}
}

// TestServeDefaultFinalFlushStaysShort: without the setting, a control plane
// that hangs or refuses holds a stopping serve for 5 seconds at most.
func TestServeDefaultFinalFlushStaysShort(t *testing.T) {
	for name, tc := range map[string]struct {
		down  int
		delay time.Duration
	}{"hangs": {delay: 20 * time.Second}, "refuses": {down: 1 << 20}} {
		t.Run(name, func(t *testing.T) {
			plane, url := newDrainPlane(t)
			dir := drainEnv(t, url)
			run := startServe(t, supervisedServeConfig(url, dir))
			time.Sleep(300 * time.Millisecond)
			plane.mu.Lock()
			plane.down, plane.delay = tc.down, tc.delay
			plane.mu.Unlock()
			queueHookRecord(t, dir, "last")
			start := time.Now()
			run.cancel()
			stopped(t, run)
			if took := time.Since(start); took > 6*time.Second {
				t.Errorf("stopped after %s", took)
			}
		})
	}
}

func stopped(t *testing.T, run *serveRun) {
	t.Helper()
	select {
	case code := <-run.code:
		run.code <- code
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
}
