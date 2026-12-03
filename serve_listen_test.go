package connectorruntime

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The governed surface of serve is the owner-only Unix socket. Its TCP
// listener must not be reachable from other hosts unless an operator asks
// for that explicitly.
func TestServeTCPListenerDefaultsToLoopback(t *testing.T) {
	host, _, err := net.SplitHostPort(defaultListenAddr)
	if err != nil {
		t.Fatalf("defaultListenAddr %q: %v", defaultListenAddr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		t.Fatalf("defaultListenAddr = %q, want a loopback address (127.0.0.1:8085)", defaultListenAddr)
	}
}

func TestServeHelpNamesLoopbackDefault(t *testing.T) {
	text := commandHelp["serve"]
	if !strings.Contains(text, "default 127.0.0.1:8085") {
		t.Fatalf("serve help does not name the loopback default:\n%s", text)
	}
}

func TestServeWarnsOnlyWhenTCPListenerIsNotLoopback(t *testing.T) {
	for _, tc := range []struct {
		addr     string
		wantWarn bool
	}{
		{addr: "127.0.0.1:0", wantWarn: false},
		{addr: "localhost:0", wantWarn: false},
		{addr: "0.0.0.0:0", wantWarn: true},
		{addr: ":0", wantWarn: true},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			logs := runServeBriefly(t, tc.addr)
			warned := strings.Contains(logs, "level=WARN") && strings.Contains(logs, "runtime_http_listener_not_loopback")
			if warned != tc.wantWarn {
				t.Fatalf("addr %q: warned = %v, want %v; logs:\n%s", tc.addr, warned, tc.wantWarn, logs)
			}
		})
	}
}

// runServeBriefly starts serve on addr, waits for its Unix socket, stops it
// and returns what it logged.
func runServeBriefly(t *testing.T, addr string) string {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	tempDir := shortSocketTempDir(t)
	socketPath := filepath.Join(tempDir, "runtime.sock")
	cfg := Config{RuntimeToken: "kh_live_12345678901234567890", RuntimeControlPlaneURL: "http://127.0.0.1:1", RuntimeStateDir: tempDir}
	ctx, cancel := context.WithCancel(context.Background())
	finished := make(chan int, 1)
	go func() { finished <- runServeContext(ctx, cfg, socketPath, addr) }()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case code := <-finished:
		if code != 0 {
			t.Fatalf("runServeContext exit = %d, want 0; logs:\n%s", code, logs.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runtime did not stop")
	}
	return logs.String()
}
