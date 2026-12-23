package connectorruntime

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

// The formal property tests run the compiled kei-proxy as separate processes,
// so its environment, output streams and files are the real ones.

// proxyProcess is how one kei-proxy process is started.
type proxyProcess struct {
	binary string
	// root holds the state, home, temporary and working directories, so
	// reading it finds a file that the process leaves in any of them.
	root string
	env  []string
}

func (p proxyProcess) stateDir() string { return filepath.Join(p.root, "state") }

// newProxyProcess gives binary its own directories and an environment with
// nothing inherited from the machine that runs the test.
func newProxyProcess(t *testing.T, binary, controlPlaneURL, socketPath string, env ...string) proxyProcess {
	t.Helper()
	root := t.TempDir()
	for _, dir := range []string{"state", "home", "tmp", "work"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return proxyProcess{binary: binary, root: root, env: append([]string{
		"PATH=/usr/bin:/bin",
		"HOME=" + filepath.Join(root, "home"),
		"TMPDIR=" + filepath.Join(root, "tmp"),
		"KEI_RUNTIME_TOKEN=" + heartbeatTestToken,
		"KEI_RUNTIME_CONTROL_PLANE_URL=" + controlPlaneURL,
		"KEI_RUNTIME_STATE_DIR=" + filepath.Join(root, "state"),
		"KEI_RUNTIME_SOCKET_PATH=" + socketPath,
		"KEI_PROXY_LISTEN_ADDR=127.0.0.1:0",
		"KEI_PROXY_HARNESS_RESYNC_INTERVAL=off",
	}, env...)}
}

var formalBinary struct {
	once sync.Once
	path string
}

// formalProxyBinary builds kei-proxy once for all formal tests, in the
// directory that TestMain removes at the end.
func formalProxyBinary(t *testing.T) string {
	t.Helper()
	formalBinary.once.Do(func() {
		path := filepath.Join(filepath.Dir(os.Getenv("KEI_RUNTIME_STATE_DIR")), "kei-proxy-formal")
		buildKeiProxy(t, path, "netgo")
		formalBinary.path = path
	})
	if formalBinary.path == "" {
		t.Fatal("kei-proxy did not build")
	}
	return formalBinary.path
}

func (p proxyProcess) with(env ...string) proxyProcess {
	p.env = append(append([]string(nil), p.env...), env...)
	return p
}

// run runs one command to its end.
func (p proxyProcess) run(t *testing.T, stdin string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, p.binary, args...)
	var out, errOut bytes.Buffer
	cmd.Dir = filepath.Join(p.root, "work")
	cmd.Env, cmd.Stdin, cmd.Stdout, cmd.Stderr = p.env, strings.NewReader(stdin), &out, &errOut
	if err := cmd.Run(); err != nil && cmd.ProcessState == nil {
		t.Fatalf("kei-proxy %v: %v", args, err)
	}
	return cmd.ProcessState.ExitCode(), out.String(), errOut.String()
}

// serve starts the daemon and waits until it holds its identity. stop ends it
// as a service manager does and returns what it logged.
func (p proxyProcess) serve(t *testing.T, socketPath string) (stop func() string) {
	t.Helper()
	cmd := exec.Command(p.binary, "serve")
	var logs bytes.Buffer
	cmd.Dir = filepath.Join(p.root, "work")
	cmd.Env, cmd.Stdout, cmd.Stderr = p.env, &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	stopped := false
	stop = func() string {
		if !stopped {
			stopped = true
			_ = cmd.Process.Signal(syscall.SIGTERM)
			select {
			case <-done:
			case <-time.After(15 * time.Second):
				_ = cmd.Process.Kill()
				<-done
				t.Errorf("kei-proxy serve did not stop:\n%s", logs.String())
			}
		}
		return logs.String()
	}
	t.Cleanup(func() { stop() })

	deadline := time.Now().Add(15 * time.Second)
	for telemetryStatus(socketPath).Eligibility == "" || telemetryStatus(socketPath).Eligibility == "unknown" {
		select {
		case <-done:
			stopped = true
			t.Fatalf("kei-proxy serve stopped:\n%s", logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("kei-proxy serve has no identity:\n%s", stop())
		}
		time.Sleep(10 * time.Millisecond)
	}
	return stop
}

func unixClient(socketPath string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
		},
	}}
}

// telemetryStatus is the daemon's own delivery report, zero while it is down.
func telemetryStatus(socketPath string) (status diagnostics.FirstPartyTelemetryStatus) {
	resp, err := unixClient(socketPath).Get("http://localhost" + diagnostics.FirstPartyTelemetryStatusPath)
	if err != nil {
		return status
	}
	defer resp.Body.Close()
	_ = json.NewDecoder(resp.Body).Decode(&status)
	return status
}

// readTree returns every regular file under dir by path.
func readTree(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || !info.Mode().IsRegular() {
			return err
		}
		data, err := os.ReadFile(path)
		files[path] = data
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
