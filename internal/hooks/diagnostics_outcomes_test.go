package hooks

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

func TestDiagnosticOutcomeExcludesUntrustedHookContent(t *testing.T) {
	for _, eventName := range []string{"PostToolUse", "PostToolUseFailure"} {
		clean, ok := diagnosticOutcome("claude", ToolInput{ToolName: "Bash", EventName: eventName})
		if !ok {
			t.Fatal("clean event rejected")
		}
		var input ToolInput
		// Unknown fields (including credentials, output, and duration) must not
		// enter the typed projection. Harness session IDs are not runtime IDs.
		if err := json.Unmarshal([]byte(`{"tool_name":"Bash","hook_event_name":"`+eventName+`","tool_input":{"command":"secret-command","token":"secret-token"},"tool_response":"secret-result","error":"secret-raw-error","prompt":"secret-prompt","session_id":"untrusted-session","cwd":"/private/path","tool_use_id":"untrusted-call","native_decision":"deny","duration_ms":100,"runtime_token":"hook-token"}`), &input); err != nil {
			t.Fatal(err)
		}
		got, ok := diagnosticOutcome("claude", input)
		if !ok || !reflect.DeepEqual(clean, got) {
			t.Fatalf("hook content changed diagnostic: %+v", got)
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
		{name: "opencode completion with unknown outcome", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post"}, outcome: diagnostics.OutcomeUnknown, harness: diagnostics.HarnessOpenCode, want: true},
		{name: "opencode pre-call is not completion", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "pre"}, want: false},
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
