package diagnostics

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFirstPartySocketReporterUsesTokenlessContentFreeSocketRequest(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "kd-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "runtime.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != FirstPartyToolOutcomePath || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected socket request: method=%s path=%s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 513))
		if err != nil {
			t.Errorf("read request body: %v", err)
		}
		if len(body) > 512 {
			t.Errorf("request exceeded body bound: %d", len(body))
		}
		var fields map[string]any
		if err := json.Unmarshal(body, &fields); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if len(fields) != 4 || fields["schema"] != FirstPartyToolOutcomeSchema || fields["harness"] != string(HarnessCodex) || fields["tool_name"] != "shell" || fields["outcome"] != string(OutcomeSuccess) {
			t.Errorf("unexpected event projection: %#v", fields)
		}
		for _, forbidden := range []string{"runtime-secret", "prompt-canary", "args-canary", "result-canary", "path-canary", "raw-error-canary", "session"} {
			if strings.Contains(string(body), forbidden) {
				t.Errorf("request included forbidden content %q", forbidden)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})}
	go func() { _ = server.Serve(listener) }()
	defer server.Close()

	reporter := NewFirstPartySocketReporter(socketPath)
	if reporter == nil || !reporter.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessCodex, ToolName: "shell", Outcome: OutcomeSuccess}, TraceRef{}) {
		t.Fatal("valid event was not accepted by local socket")
	}
}

func TestFirstPartySocketReporterFailsOpenWhenDaemonUnavailable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.sock")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("expected missing socket, stat err=%v", err)
	}
	reporter := NewFirstPartySocketReporter(path)
	if reporter.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessCodex, ToolName: "shell", Outcome: OutcomeSuccess}, TraceRef{}) {
		t.Fatal("missing daemon accepted an event")
	}
}

func TestFirstPartyToolOutcomeRequestAcceptsOpenCodeStatus(t *testing.T) {
	for _, event := range []ToolOutcome{
		{Harness: HarnessOpenCode, ToolName: "shell", Outcome: OutcomeSuccess},
		{Harness: HarnessOpenCode, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
	} {
		request, ok := NewFirstPartyToolOutcomeRequest(event)
		if !ok {
			t.Fatalf("rejected OpenCode status: %+v", event)
		}
		got, ok := request.ToolOutcome()
		if !ok || got != event {
			t.Fatalf("round trip = %+v, %v; want %+v", got, ok, event)
		}
	}
}

func TestFirstPartyToolOutcomeRequestValidatesOptionalPiRunReference(t *testing.T) {
	valid := FirstPartyToolOutcomeRequest{
		Schema: FirstPartyToolOutcomeSchema, Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess,
		TraceSessionID: "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e", AgentRunID: "0193f6a2-7c1f-7d10-8a11-2b3c4d5e6f70",
	}
	if _, ok := valid.ToolOutcome(); !ok || valid.TraceReference().SessionID != valid.TraceSessionID || valid.TraceReference().AgentRunID != valid.AgentRunID {
		t.Fatal("valid Pi run reference was rejected")
	}
	for _, invalid := range []FirstPartyToolOutcomeRequest{
		{Schema: FirstPartyToolOutcomeSchema, Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess, TraceSessionID: valid.TraceSessionID},
		{Schema: FirstPartyToolOutcomeSchema, Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess, TraceSessionID: "not-an-id", AgentRunID: valid.AgentRunID},
	} {
		if _, ok := invalid.ToolOutcome(); ok {
			t.Errorf("accepted invalid correlation reference: %+v", invalid)
		}
	}
}

func TestFirstPartyToolOutcomeRequestRejectsUnsupportedProjection(t *testing.T) {
	invalid := []ToolOutcome{
		{Harness: HarnessCodex, ToolName: "shell", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessOpenCode, ToolName: "shell", Outcome: OutcomeError},
		{Harness: HarnessClaudeCode, ToolName: "shell", Outcome: OutcomeError},
		{Harness: HarnessClaudeCode, ToolName: "bad tool", Outcome: OutcomeSuccess},
	}
	for _, event := range invalid {
		if _, ok := NewFirstPartyToolOutcomeRequest(event); ok {
			t.Errorf("accepted unsupported projection: %+v", event)
		}
	}
}
