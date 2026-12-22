package diagnostics

import (
	"net/http"
	"testing"
)

func TestFirstPartyCodexUsesSuccessOnlyProjection(t *testing.T) {
	e := testFirstParty(func(r *http.Request) (*http.Response, error) { return response(200), nil })
	if !e.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessCodex, ToolName: "Read", Outcome: OutcomeSuccess}, TraceRef{}) {
		t.Fatal("Codex success callback rejected")
	}
	record := <-e.queue
	if got := record.Body.GetStringValue(); got != "codex.tool_execution_end" {
		t.Fatalf("body = %q", got)
	}
	attributes := map[string]string{}
	for _, attribute := range record.Attributes {
		attributes[attribute.Key] = attribute.Value.GetStringValue()
	}
	if attributes["kei.harness.name"] != "codex" || attributes["operation.outcome"] != "success" || attributes["kei.tool.name"] != "Read" {
		t.Fatalf("unexpected projected attributes: %v", attributes)
	}
	if e.RecordToolOutcomeLog(ToolOutcome{Harness: HarnessCodex, ToolName: "Read", Outcome: OutcomeError, ErrorCode: ErrorExecutionFailed}, TraceRef{}) {
		t.Fatal("Codex failure inferred without a failure callback")
	}
}
