package diagnostics

import "testing"

func TestFirstPartyPiAcceptsOnlyBoundedObservedOutcomes(t *testing.T) {
	valid := []ToolOutcome{
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess},
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeUnknown},
	}
	for _, event := range valid {
		if !validFirstPartyOutcome(event) {
			t.Errorf("rejected Pi completion: %+v", event)
		}
		if _, ok := NewFirstPartyToolOutcomeRequest(event); !ok {
			t.Errorf("rejected Pi socket projection: %+v", event)
		}
	}
	invalid := []ToolOutcome{
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeError},
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeSuccess, ErrorCode: ErrorExecutionFailed},
		{Harness: HarnessPi, ToolName: "read", Outcome: OutcomeUnknown, ErrorCode: ErrorUnknown},
	}
	for _, event := range invalid {
		if validFirstPartyOutcome(event) {
			t.Errorf("accepted unsupported Pi completion: %+v", event)
		}
	}
}
