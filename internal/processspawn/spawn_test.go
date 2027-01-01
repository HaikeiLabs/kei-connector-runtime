package processspawn

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

func TestExplicitHarnessSpawnUsesTokenlessRuntimeProcessSpanProtocol(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix sockets and /bin/sh")
	}
	shortDir, err := os.MkdirTemp("/tmp", "ps-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(shortDir)
	socket := filepath.Join(shortDir, "runtime.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var endBody string
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "" {
			t.Errorf("request included runtime authorization header")
		}
		if got := r.Header.Get("X-Kei-Session"); got != "named-session" {
			t.Errorf("X-Kei-Session = %q, want named-session", got)
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case diagnostics.ProcessSpawnMintPath:
			_, _ = w.Write([]byte(`{"schema":"kei.process-spawn-context/v1","handle":"one-use"}`))
		case diagnostics.ProcessSpanStartPath:
			if body["harness"] != "codex" || body["handle"] != "one-use" {
				t.Errorf("start body = %v", body)
			}
			_, _ = w.Write([]byte(`{"schema":"kei.process-spawn-context/v1","trace_session_id":"runtime-session","agent_run_id":"runtime-child"}`))
		case diagnostics.ProcessSpanEndPath:
			encoded, _ := json.Marshal(body)
			endBody = string(encoded)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()
	oldSession, hadSession := os.LookupEnv(TraceSessionEnv)
	oldRun, hadRun := os.LookupEnv(AgentRunEnv)
	_ = os.Setenv(TraceSessionEnv, "parent-session")
	_ = os.Setenv(AgentRunEnv, "parent-run")
	defer func() {
		if hadSession {
			_ = os.Setenv(TraceSessionEnv, oldSession)
		} else {
			_ = os.Unsetenv(TraceSessionEnv)
		}
		if hadRun {
			_ = os.Setenv(AgentRunEnv, oldRun)
		} else {
			_ = os.Unsetenv(AgentRunEnv)
		}
	}()
	var out, stderr bytes.Buffer
	code := Run([]string{"--harness", "codex", "--", "/bin/sh", "-c", "exit 7"}, &out, &stderr, Config{SocketPath: socket, SessionID: "named-session"})
	if code != 7 || !strings.Contains(endBody, `"exit_class":"nonzero"`) || strings.Contains(endBody, "argv") {
		t.Fatalf("code=%d end=%s stderr=%q", code, endBody, stderr.String())
	}
}

func TestRunChildExitAndError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	var out, stderr bytes.Buffer
	if code := runChild(context.Background(), []string{"/bin/sh", "-c", "exit 7"}, nil, &out, &stderr); code != 7 {
		t.Fatalf("exit code = %d, want 7", code)
	}
	stderr.Reset()
	if code := runChild(context.Background(), []string{"/path/that/does/not/exist"}, nil, &out, &stderr); code != 1 || stderr.String() == "" {
		t.Fatalf("start error code=%d stderr=%q", code, stderr.String())
	}
}

func TestRunChildCancellation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses /bin/sh")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		// Delay until the child has time to start; cancellation is observed by Wait.
		<-time.After(30 * time.Millisecond)
		cancel()
	}()
	var out, stderr bytes.Buffer
	if code := runChild(ctx, []string{"/bin/sh", "-c", "sleep 10"}, nil, &out, &stderr); code != 128+15 {
		t.Fatalf("cancel code = %d, want 143", code)
	}
}

func TestStripHandleDropsAmbientCarrier(t *testing.T) {
	got := stripHandle([]string{"A=value", HandleEnv + "=opaque", TraceSessionEnv + "=session", AgentRunEnv + "=run", "B=value"})
	if len(got) != 2 || got[0] != "A=value" || got[1] != "B=value" {
		t.Fatalf("environment = %#v", got)
	}
}
