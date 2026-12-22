package diagnostics

import (
	"net/http"
	"testing"
)

func TestFirstPartyOpenCodeOutcomeProjection(t *testing.T) {
	for _, tc := range []struct {
		outcome Outcome
		code    ErrorCode
		want    string
	}{
		{outcome: OutcomeSuccess, want: "success"},
		{outcome: OutcomeError, code: ErrorExecutionFailed, want: "error"},
		{outcome: OutcomeUnknown, want: "unknown"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			e := testFirstParty(func(r *http.Request) (*http.Response, error) { return response(200), nil })
			if !e.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessOpenCode, ToolName: "bash", Outcome: tc.outcome, ErrorCode: tc.code}, TraceRef{}) {
				t.Fatal("OpenCode completion callback rejected")
			}
			record := <-e.queue
			if got := record.Body.GetStringValue(); got != "opencode.tool_execution_end" {
				t.Fatalf("body = %q", got)
			}
			attributes := map[string]string{}
			for _, attribute := range record.Attributes {
				attributes[attribute.Key] = attribute.Value.GetStringValue()
			}
			if attributes["kei.harness.name"] != "opencode" || attributes["operation.outcome"] != tc.want || attributes["kei.tool.name"] != "bash" {
				t.Fatalf("unexpected projected attributes: %v", attributes)
			}
			if tc.outcome == OutcomeError {
				if attributes["error.category"] != "tool_execution" || attributes["error.code"] != "execution_failed" {
					t.Fatalf("missing bounded error classification: %v", attributes)
				}
			} else if _, ok := attributes["error.code"]; ok {
				t.Fatalf("non-error result must not claim an error: %v", attributes)
			}
		})
	}
}
