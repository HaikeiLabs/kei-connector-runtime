package diagnostics

import (
	"net/http"
	"testing"
)

func TestFirstPartyOpenCodeRecordsCompletionWithUnknownOutcome(t *testing.T) {
	e := testFirstParty(func(r *http.Request) (*http.Response, error) { return response(200), nil })
	if !e.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessOpenCode, ToolName: "bash", Outcome: OutcomeUnknown}, TraceRef{}) {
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
	if attributes["kei.harness.name"] != "opencode" || attributes["operation.outcome"] != "unknown" || attributes["kei.tool.name"] != "bash" {
		t.Fatalf("unexpected projected attributes: %v", attributes)
	}
	if _, ok := attributes["error.code"]; ok {
		t.Fatalf("unknown result must not claim an error: %v", attributes)
	}
}
