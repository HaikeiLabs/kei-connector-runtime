package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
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

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// TestServeDaemonOverUnixSocket runs the released binary as a daemon on a
// temporary Unix socket, makes real HTTP requests through the socket, and
// checks that SIGTERM removes the socket while the bounded final flush keeps
// audit data it could not deliver.
func TestServeDaemonOverUnixSocket(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the kei-proxy binary")
	}
	binary := filepath.Join(t.TempDir(), "kei-proxy")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	// Keep the socket path short enough for macOS's Unix socket limit.
	socketDir, err := os.MkdirTemp(os.TempDir(), "h201-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "runtime.sock")

	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "audit.jsonl")
	line, err := json.Marshal(keiruntime.DecisionEvent{
		SpanID: "hai201-daemon-retained", InvokingSubject: "user-1", AgentID: "agent-1",
		Framework: "claude", ToolName: "web_search", Decision: "allow",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(auditPath, append(line, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}

	var stderr bytes.Buffer
	cmd := exec.Command(binary, "serve")
	cmd.Env = append(os.Environ(),
		"KEI_RUNTIME_TOKEN=kh_live_12345678901234567890",
		// Nothing listens on port 1, so every flush fails fast.
		"KEI_RUNTIME_CONTROL_PLANE_URL=http://127.0.0.1:1",
		"KEI_RUNTIME_SOCKET_PATH="+socketPath,
		"KEI_PROXY_LISTEN_ADDR=127.0.0.1:0",
		"KEI_PROXY_MCP_LISTEN_ADDR=127.0.0.1:0",
		"KEI_PROXY_AUDIT="+auditPath,
		// serve claims its state directory; never share the host's.
		"KEI_RUNTIME_STATE_DIR="+t.TempDir(),
		// Never run the real `kei harness sync` from a test.
		"KEI_PROXY_HARNESS_RESYNC_INTERVAL=off",
	)
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = cmd.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("kei-proxy stderr:\n%s", stderr.String())
		}
	})

	var info os.FileInfo
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if info, err = os.Stat(socketPath); err == nil {
			break
		}
	}
	if info == nil {
		t.Fatalf("daemon did not create %s", socketPath)
	}
	if info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %v, want 0600 socket", info.Mode())
	}

	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	for path, want := range map[string]int{"/readyz": http.StatusOK, "/v1/model-config": http.StatusUnauthorized} {
		resp, err := client.Get("http://localhost" + path)
		if err != nil {
			t.Fatalf("GET %s over Unix socket: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET %s status = %d, want %d", path, resp.StatusCode, want)
		}
	}
	transport.CloseIdleConnections()

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		exited <- err // let the cleanup observe the exit
		if err != nil {
			t.Fatalf("daemon exit after SIGTERM: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not exit within the shutdown budget")
	}
	if _, err := os.Stat(socketPath); !os.IsNotExist(err) {
		t.Fatalf("socket after SIGTERM: stat err = %v, want not-exist", err)
	}
	var retained bool
	_ = filepath.WalkDir(auditDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, readErr := os.ReadFile(path)
		if readErr == nil && strings.Contains(string(data), "hai201-daemon-retained") {
			retained = true
		}
		return nil
	})
	if !retained {
		t.Fatal("undelivered audit record was not retained after the failed shutdown flush")
	}
}

// TestServeReadsKeiYAML starts serve with no runtime settings in its
// environment, only a temp-home kei.yaml, and shows the token from the file
// reaches the control plane as Bearer auth. The process's HOME points at the
// temp home, so it can never read the real ~/.config/kei.yaml.
func TestServeReadsKeiYAML(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the kei-proxy binary")
	}
	binary := filepath.Join(t.TempDir(), "kei-proxy")
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	const fileToken = "kh_live_12345678901234567890"
	var mu sync.Mutex
	var authorizations []string
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authorizations = append(authorizations, r.Header.Get("Authorization"))
		mu.Unlock()
		switch r.URL.Path {
		case "/api/v1/runtime/whoami":
			_ = json.NewEncoder(w).Encode(keiruntime.RuntimeIdentity{ID: "installation-1", OrgID: "org-1", Status: "active", BindingStatus: "verified"})
		case "/api/v1/runtime:heartbeat":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(controlPlane.Close)

	home := t.TempDir()
	configDir := filepath.Join(home, ".config")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(configDir, "kei.yaml")
	contents := "# written like kei setup writes it\ncontrol_plane_url: \"" + controlPlane.URL + "\"\nruntime_token: \"" + fileToken + "\"\n"
	if err := os.WriteFile(configPath, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}

	socketDir, err := os.MkdirTemp(os.TempDir(), "kei-serve-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(socketDir) })
	socketPath := filepath.Join(socketDir, "runtime.sock")

	// Drop the host's runtime settings and HOME, so only the file supplies
	// the token and the URL.
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "KEI_RUNTIME_TOKEN=") ||
			strings.HasPrefix(kv, "KEI_RUNTIME_CONTROL_PLANE_URL=") || strings.HasPrefix(kv, "KEI_RUNTIME_TOKEN_SOURCE=") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"HOME="+home,
		"KEI_RUNTIME_SOCKET_PATH="+socketPath,
		"KEI_PROXY_LISTEN_ADDR=127.0.0.1:0",
		"KEI_PROXY_MCP_LISTEN_ADDR=127.0.0.1:0",
		// serve claims its state directory; never share the host's.
		"KEI_RUNTIME_STATE_DIR="+t.TempDir(),
		// Never run the real `kei harness sync` from a test.
		"KEI_PROXY_HARNESS_RESYNC_INTERVAL=off",
	)
	var stderr bytes.Buffer
	cmd := exec.Command(binary, "serve")
	cmd.Env = env
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		select {
		case <-exited:
		default:
			_ = cmd.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("kei-proxy stderr:\n%s", stderr.String())
		}
	})

	var info os.FileInfo
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if info, err = os.Stat(socketPath); err == nil {
			break
		}
	}
	if info == nil {
		t.Fatalf("daemon did not create %s", socketPath)
	}
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
	resp, err := client.Get("http://localhost/readyz")
	if err != nil {
		t.Fatalf("GET /readyz over Unix socket: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /readyz status = %d, want 200 with the kei.yaml values", resp.StatusCode)
	}

	// The daemon talks to the control plane with the token from the file.
	wantAuth := "Bearer " + fileToken
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		mu.Lock()
		saw := slices.Contains(authorizations, wantAuth)
		mu.Unlock()
		if saw {
			break
		}
		if err := cmd.Process.Signal(syscall.Signal(0)); err != nil {
			t.Fatalf("daemon exited early; stderr:\n%s", stderr.String())
		}
	}
	mu.Lock()
	saw := slices.Contains(authorizations, wantAuth)
	mu.Unlock()
	if !saw {
		t.Fatalf("the control plane never saw the kei.yaml token; stderr:\n%s", stderr.String())
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		exited <- err // let the cleanup observe the exit
		if err != nil {
			t.Fatalf("daemon exit after SIGTERM: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("daemon did not exit within the shutdown budget")
	}
}
