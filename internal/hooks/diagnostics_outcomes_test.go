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
		{name: "codex success-only post", kind: "codex", input: ToolInput{ToolName: "Read", EventName: "PostToolUse"}, outcome: diagnostics.OutcomeSuccess, want: true},
		{name: "opencode status unavailable", kind: "opencode", input: ToolInput{ToolName: "bash", Phase: "post", ToolInput: []byte(`{"command":"never-export-this"}`)}, outcome: diagnostics.OutcomeUnknown, want: true},
		{name: "permission decision is not outcome", kind: "claude", input: ToolInput{ToolName: "Bash", EventName: "PermissionDenied"}, want: false},
		{name: "codex missing post is not inferred", kind: "codex", input: ToolInput{ToolName: "Read", EventName: "Stop"}, want: false},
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
			if got.Harness != diagnostics.Harness(tc.kind) || got.ToolName == "" || got.Outcome != tc.outcome || got.ErrorCode != tc.code || got.Duration != 0 {
				t.Fatalf("unexpected content-free event: %+v", got)
			}
			if got.ToolName != "shell" && got.ToolName != "Read" {
				t.Fatalf("unexpected tool mapping: %q", got.ToolName)
			}
		})
	}
}
