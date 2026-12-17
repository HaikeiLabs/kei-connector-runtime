package diagnostics

import (
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/outcome"
)

// TestToolOutcomeRejectsAuditOnlyOutcomes pins that diagnostics validation
// stays strict after internal/outcome gained denied and cancelled for the
// audit flush: a policy decision or a cancel is never a diagnostics tool
// outcome (docs/outcome-vocabulary.md).
func TestToolOutcomeRejectsAuditOnlyOutcomes(t *testing.T) {
	codes := []ErrorCode{"", ErrorCancelled, ErrorExecutionFailed, ErrorUnknown}
	for _, value := range []Outcome{outcome.OutcomeDenied, outcome.OutcomeCancelled} {
		for _, code := range codes {
			event := ToolOutcome{Harness: HarnessClaudeCode, ToolName: "Bash", Outcome: value, ErrorCode: code}
			if event.valid() {
				t.Errorf("ToolOutcome{Outcome: %q, ErrorCode: %q}.valid() = true, want false", value, code)
			}
		}
	}
	// Control: the same event with an accepted outcome is valid, so the
	// rejection above is about the outcome and nothing else.
	if !(ToolOutcome{Harness: HarnessClaudeCode, ToolName: "Bash", Outcome: OutcomeSuccess}).valid() {
		t.Fatal("control event with outcome success was rejected")
	}
}
