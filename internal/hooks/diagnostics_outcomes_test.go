package hooks

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

type recordingOutcomeDiagnostics struct {
	events []diagnostics.ToolOutcome
}

func (r *recordingOutcomeDiagnostics) RecordToolOutcomeLog(event diagnostics.ToolOutcome, _ diagnostics.TraceRef) bool {
	r.events = append(r.events, event)
	return true
}

func TestHookReportsOnlySupportedOutcomesToFirstPartyRecorder(t *testing.T) {
	recorder := &recordingOutcomeDiagnostics{}
	for _, test := range []struct {
		kind  string
		input string
	}{
		{kind: "codex", input: `{"tool_name":"Read","hook_event_name":"PostToolUse"}`},
		{kind: "codex", input: `{"tool_name":"Read","hook_event_name":"PreToolUse","native_decision":"deny"}`},
		{kind: "opencode", input: `{"tool_name":"bash","phase":"post","execution_outcome":"success"}`},
	} {
		code := ReportPermissions([]string{test.kind}, strings.NewReader(test.input), io.Discard, Config{FirstPartyDiagnostics: recorder})
		if code != 0 {
			t.Fatalf("%s hook exit code = %d", test.kind, code)
		}
	}
	if len(recorder.events) != 2 || recorder.events[0].Harness != diagnostics.HarnessCodex || recorder.events[0].ToolName != "Read" || recorder.events[0].Outcome != diagnostics.OutcomeSuccess || recorder.events[1].Harness != diagnostics.HarnessOpenCode || recorder.events[1].ToolName != "shell" || recorder.events[1].Outcome != diagnostics.OutcomeSuccess {
		t.Fatalf("unexpected events without runtime credentials: %+v", recorder.events)
	}
}

func TestDiagnosticOutcomeHarnessFixtures(t *testing.T) {
	cases := []struct {
		kind    string
		fixture string
		harness diagnostics.Harness
		outcome diagnostics.Outcome
	}{
		{"codex", "codex/post-tool-use.json", diagnostics.HarnessCodex, diagnostics.OutcomeSuccess},
		{"opencode", "opencode/tool-execute-after.json", diagnostics.HarnessOpenCode, diagnostics.OutcomeUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "hooks", tc.fixture))
			if err != nil {
				t.Fatal(err)
			}
			var input ToolInput
			if err := json.Unmarshal(data, &input); err != nil {
				t.Fatal(err)
			}
			got, ok := diagnosticOutcome(tc.kind, input)
			if !ok || got.Harness != tc.harness || got.Outcome != tc.outcome || got.ToolName == "" || got.ErrorCode != "" || got.Duration != 0 {
				t.Fatalf("unexpected fixture projection: %+v, supported=%v", got, ok)
			}
		})
	}
}

func TestDiagnosticOutcomeExcludesUntrustedHookContent(t *testing.T) {
	cases := []struct {
		kind string
		json string
	}{
		{"claude", `"hook_event_name":"PostToolUse"`},
		{"claude", `"hook_event_name":"PostToolUseFailure"`},
		{"codex", `"hook_event_name":"PostToolUse"`},
		{"opencode", `"phase":"post","execution_outcome":"success"`},
	}
	for _, tc := range cases {
		cleanInput := ToolInput{ToolName: "Bash", EventName: "PostToolUse"}
		if tc.kind == "claude" && strings.Contains(tc.json, "PostToolUseFailure") {
			cleanInput.EventName = "PostToolUseFailure"
		}
		if tc.kind == "opencode" {
			cleanInput = ToolInput{ToolName: "bash", Phase: "post", ExecutionOutcome: "success"}
		}
		clean, ok := diagnosticOutcome(tc.kind, cleanInput)
		if !ok {
			t.Fatalf("clean %s event rejected", tc.kind)
		}
		var input ToolInput
		// Unknown fields (including credentials, output, and duration) must not
		// enter the typed projection. Harness session IDs are not runtime IDs.
		payload := `{"tool_name":"Bash",` + tc.json + `,"tool_input":{"command":"secret-command","token":"secret-token"},"tool_response":"secret-result","error":"secret-raw-error","prompt":"secret-prompt","session_id":"untrusted-session","cwd":"/private/path","tool_use_id":"untrusted-call","native_decision":"deny","duration_ms":100,"runtime_token":"hook-token"}`
		if tc.kind == "opencode" {
			payload = `{"tool_name":"bash",` + tc.json + `,"input":{"command":"secret-command","token":"secret-token"},"output":"secret-result","error":"secret-raw-error","session_id":"untrusted-session","directory":"/private/path","call_id":"untrusted-call","runtime_token":"hook-token"}`
		}
		if err := json.Unmarshal([]byte(payload), &input); err != nil {
			t.Fatal(err)
		}
		got, ok := diagnosticOutcome(tc.kind, input)
		if !ok || !reflect.DeepEqual(clean, got) {
			t.Fatalf("%s hook content changed diagnostic: %+v", tc.kind, got)
		}
	}
}

func TestDiagnosticOutcomeCoverageIsConservative(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		input   ToolInput
		outcome diagnostics.Outcome
		code    diagnostics.ErrorCode
		harness diagnostics.Harness
		want    bool
	}{
		{name: "claude success", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PostToolUse"}, outcome: diagnostics.OutcomeSuccess, harness: diagnostics.HarnessClaudeCode, want: true},
		{name: "claude failure", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PostToolUseFailure"}, outcome: diagnostics.OutcomeError, code: diagnostics.ErrorExecutionFailed, harness: diagnostics.HarnessClaudeCode, want: true},
		{name: "permission decision is not outcome", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PermissionDenied"}, want: false},
		{name: "missing callback", kind: "claude", input: ToolInput{ToolName: "Bash", Phase: "post"}, want: false},
		{name: "unknown callback", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "FutureEvent", Phase: "post"}, want: false},
		{name: "flush is not completion", kind: "claude", input: ToolInput{EventName: "Stop"}, want: false},
		{name: "session end is not completion", kind: "claude", input: ToolInput{EventName: "SessionEnd"}, want: false},
		{name: "pre-tool hook is not completion", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PreToolUse"}, want: false},
		{name: "codex success", kind: "codex", input: ToolInput{ToolName: "Read", EventName: "PostToolUse"}, outcome: diagnostics.OutcomeSuccess, harness: diagnostics.HarnessCodex, want: true},
		{name: "codex missing callback is not failure", kind: "codex", input: ToolInput{ToolName: "Read", Phase: "post"}, want: false},
		{name: "codex failure is not reported by post hook", kind: "codex", input: ToolInput{ToolName: "Read", EventName: "PostToolUseFailure"}, want: false},
		{name: "opencode v2 success", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post", ExecutionOutcome: "success"}, outcome: diagnostics.OutcomeSuccess, harness: diagnostics.HarnessOpenCode, want: true},
		{name: "opencode v2 error", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post", ExecutionOutcome: "error"}, outcome: diagnostics.OutcomeError, code: diagnostics.ErrorExecutionFailed, harness: diagnostics.HarnessOpenCode, want: true},
		{name: "opencode legacy post is unknown", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post"}, outcome: diagnostics.OutcomeUnknown, harness: diagnostics.HarnessOpenCode, want: true},
		{name: "opencode unrecognized outcome remains unknown", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post", ExecutionOutcome: "raw-error-canary"}, outcome: diagnostics.OutcomeUnknown, harness: diagnostics.HarnessOpenCode, want: true},
		{name: "opencode pre is not completion", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "pre"}, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := diagnosticOutcome(tc.kind, tc.input)
			if ok != tc.want {
				t.Fatalf("supported = %v, want %v", ok, tc.want)
			}
			if !ok {
				return
			}
			if got.Harness != tc.harness || got.ToolName == "" || got.Outcome != tc.outcome || got.ErrorCode != tc.code || got.Duration != 0 {
				t.Fatalf("unexpected content-free event: %+v", got)
			}
			if got.ToolName != "shell" && got.ToolName != "Read" {
				t.Fatalf("unexpected tool mapping: %q", got.ToolName)
			}
		})
	}
}
