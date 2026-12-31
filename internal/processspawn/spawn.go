package processspawn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
)

const (
	HandleEnv       = "KEI_PROXY_PROCESS_SPAWN_HANDLE"
	TraceSessionEnv = "KEI_PROXY_TRACE_SESSION_ID"
	AgentRunEnv     = "KEI_PROXY_AGENT_RUN_ID"
)

type Config struct{ SocketPath, RuntimeToken, SessionID string }
type request struct {
	Schema         string `json:"schema"`
	TraceSessionID string `json:"trace_session_id,omitempty"`
	AgentRunID     string `json:"agent_run_id,omitempty"`
	Handle         string `json:"handle,omitempty"`
	Harness        string `json:"harness,omitempty"`
	ExitClass      string `json:"exit_class,omitempty"`
}
type response struct {
	Schema         string `json:"schema"`
	Handle         string `json:"handle"`
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
}

// Run starts a local child. Correlation is best-effort and never affects child
// execution, identity, credentials, authorization, policy, or audit behavior.
func Run(args []string, stdout, stderr io.Writer, cfg Config) int {
	harness := ""
	if len(args) >= 2 && args[0] == "--harness" {
		harness = args[1]
		if harness != "claude-code" && harness != "codex" && harness != "opencode" {
			fmt.Fprintln(stderr, "spawn: unsupported harness")
			return 2
		}
		args = args[2:]
	}
	sep := -1
	for i, arg := range args {
		if arg == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) || args[sep+1] == "" {
		fmt.Fprintln(stderr, "spawn requires -- <command> [args...]")
		return 2
	}
	childEnv := stripHandle(os.Environ())
	handle := os.Getenv(HandleEnv)
	if handle == "" {
		if os.Getenv(TraceSessionEnv) != "" && os.Getenv(AgentRunEnv) != "" {
			if minted := call(cfg, diagnostics.ProcessSpawnMintPath, request{Schema: "kei.process-spawn-context/v1", TraceSessionID: os.Getenv(TraceSessionEnv), AgentRunID: os.Getenv(AgentRunEnv)}); minted != nil {
				handle = minted.Handle
			}
		}
	} else {
		if consumed := call(cfg, diagnostics.ProcessSpawnConsumePath, request{Schema: "kei.process-spawn-context/v1", Handle: handle}); consumed != nil {
			handle = consumed.Handle
		} else {
			handle = ""
		}
	}
	var processRun string
	if harness != "" && handle != "" {
		started := call(cfg, diagnostics.ProcessSpanStartPath, request{Schema: "kei.process-spawn-context/v1", Handle: handle, Harness: harness})
		if started != nil && started.AgentRunID != "" && started.TraceSessionID != "" {
			processRun = started.AgentRunID
			childEnv = append(childEnv, TraceSessionEnv+"="+started.TraceSessionID, AgentRunEnv+"="+started.AgentRunID)
		}
	} else if handle != "" {
		childEnv = append(childEnv, HandleEnv+"="+handle)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	code, exitClass := runChildClassified(ctx, args[sep+1:], childEnv, stdout, stderr)
	if processRun != "" {
		_ = call(cfg, diagnostics.ProcessSpanEndPath, request{Schema: "kei.process-spawn-context/v1", AgentRunID: processRun, ExitClass: exitClass})
	}
	return code
}

func runChild(ctx context.Context, argv, childEnv []string, stdout, stderr io.Writer) int {
	code, _ := runChildClassified(ctx, argv, childEnv, stdout, stderr)
	return code
}

func runChildClassified(ctx context.Context, argv, childEnv []string, stdout, stderr io.Writer) (int, string) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, stdout, stderr
	cmd.Env = childEnv
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "spawn: child could not start (%s)\n", safeCategory(err))
		return 1, "launch_failure"
	}
	err := cmd.Wait()
	if ctx.Err() != nil {
		return 128 + int(syscall.SIGTERM), "signal"
	}
	if err == nil {
		return 0, "normal"
	}
	if exit, ok := err.(*exec.ExitError); ok {
		if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
			return 128 + int(status.Signal()), "signal"
		}
		return exit.ExitCode(), "nonzero"
	}
	fmt.Fprintf(stderr, "spawn: child failed (%s)\n", safeCategory(err))
	return 1, "launch_failure"
}

func call(cfg Config, path string, body request) *response {
	if cfg.SocketPath == "" || cfg.RuntimeToken == "" {
		return nil
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://unix"+path, bytes.NewReader(encoded))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+cfg.RuntimeToken)
	session.SetHeader(req, cfg.SessionID)
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "unix", cfg.SocketPath)
	}}}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return &response{Schema: "kei.process-spawn-context/v1"}
	}
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	var result response
	if json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&result) != nil || result.Schema != "kei.process-spawn-context/v1" || (result.Handle == "" && (result.AgentRunID == "" || result.TraceSessionID == "")) {
		return nil
	}
	return &result
}

func stripHandle(env []string) []string {
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, HandleEnv+"=") || strings.HasPrefix(entry, TraceSessionEnv+"=") || strings.HasPrefix(entry, AgentRunEnv+"=") {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func safeCategory(err error) string {
	if err == nil {
		return "unknown"
	}
	if errors.Is(err, os.ErrPermission) {
		return "permission"
	}
	if errors.Is(err, os.ErrNotExist) {
		return "not_found"
	}
	return "execution_error"
}
