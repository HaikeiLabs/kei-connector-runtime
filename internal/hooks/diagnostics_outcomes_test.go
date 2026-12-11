package hooks

import (
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
)

func TestDiagnosticOutcomeCoverageIsConservative(t *testing.T) {
	tests := []struct {
		name    string
		kind    string
		input   ToolInput
		outcome diagnostics.Outcome
		code    diagnostics.ErrorCode
		want    bool
	}{
		{name: "claude success", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PostToolUse"}, outcome: diagnostics.OutcomeSuccess, want: true},
		{name: "claude failure", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PostToolUseFailure"}, outcome: diagnostics.OutcomeError, code: diagnostics.ErrorExecutionFailed, want: true},
		{name: "permission decision is not outcome", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PermissionDenied"}, want: false},
		{name: "pre-tool hook is not completion", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PreToolUse"}, want: false},
		{name: "codex deferred to separate scope", kind: "codex", input: ToolInput{ToolName: "Read", EventName: "PostToolUse"}, want: false},
		{name: "opencode deferred to separate scope", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post"}, want: false},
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
			if got.Harness != diagnostics.HarnessClaudeCode || got.ToolName == "" || got.Outcome != tc.outcome || got.ErrorCode != tc.code || got.Duration != 0 {
				t.Fatalf("unexpected content-free event: %+v", got)
			}
			if got.ToolName != "shell" && got.ToolName != "Read" {
				t.Fatalf("unexpected tool mapping: %q", got.ToolName)
			}
		})
	}
}
