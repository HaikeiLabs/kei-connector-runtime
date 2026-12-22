package diagnostics

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"testing"
)

// firstPartyFirstRecord decodes the single record of a captured batch body.
func firstPartyFirstRecord(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("batch body did not decode: %v", err)
	}
	logs := decoded["resourceLogs"].([]any)[0].(map[string]any)
	scopes := logs["scopeLogs"].([]any)[0].(map[string]any)
	return scopes["logRecords"].([]any)[0].(map[string]any)
}

func firstPartyRecordAttrMap(record map[string]any) map[string]string {
	attrs := map[string]string{}
	for _, raw := range record["attributes"].([]any) {
		attr := raw.(map[string]any)
		attrs[attr["key"].(string)] = attr["value"].(map[string]any)["stringValue"].(string)
	}
	return attrs
}

// TestFirstPartyToolOutcomeCarriesAllowlistedTraceIDs covers the R2 trace
// fields: the daemon puts the trace IDs it already resolved for the hook's
// session onto tool outcomes. The hook never supplies them; the daemon
// resolves them read-only from the session reference it already holds.
func TestFirstPartyToolOutcomeCarriesAllowlistedTraceIDs(t *testing.T) {
	var body []byte
	e := testFirstParty(func(r *http.Request) (*http.Response, error) {
		body, _ = io.ReadAll(r.Body)
		return response(http.StatusCreated), nil
	})
	trace := TraceRef{
		SessionID:        "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b90",
		AgentRunID:       "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b91",
		ParentAgentRunID: "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b92",
	}
	if !e.RecordToolOutcomeLog(completion(), trace) {
		t.Fatal("traced completion was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)

	record := firstPartyFirstRecord(t, body)
	attr := func(k, v string) any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	expected := []any{
		attr("event.name", "tool_execution_end"),
		attr("kei.harness.name", "claude-code"),
		attr("kei.tool.name", "shell"),
		attr("operation.outcome", "success"),
		attr("kei.trace_session.id", trace.SessionID),
		attr("kei.agent_run.id", trace.AgentRunID),
		attr("kei.agent_run.parent_id", trace.ParentAgentRunID),
	}
	if !reflect.DeepEqual(record["attributes"], expected) {
		t.Fatalf("trace attributes mismatch:\n%v\nwant %v", record["attributes"], expected)
	}
}

// TestFirstPartyToolOutcomeTraceAttributesAreGated pins the zero value and the
// per-attribute gates: unknown trace stays off the wire, a malformed ID drops
// only its own attribute, and a parent run is never sent without its run.
func TestFirstPartyToolOutcomeTraceAttributesAreGated(t *testing.T) {
	session := "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b90"
	run := "0195ff2e-7a1b-7cc2-9c34-6f2a1d4e8b91"
	for _, tc := range []struct {
		name  string
		trace TraceRef
		want  map[string]string
	}{
		{"zero trace sends no trace attributes", TraceRef{}, map[string]string{}},
		{"malformed session id drops only itself", TraceRef{SessionID: "raw-ks-token", AgentRunID: run}, map[string]string{"kei.agent_run.id": run}},
		{"parent without run drops the parent", TraceRef{SessionID: session, ParentAgentRunID: run}, map[string]string{"kei.trace_session.id": session}},
		{"malformed parent drops only itself", TraceRef{SessionID: session, AgentRunID: run, ParentAgentRunID: "not-a-uuid"}, map[string]string{"kei.trace_session.id": session, "kei.agent_run.id": run}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body []byte
			e := testFirstParty(func(r *http.Request) (*http.Response, error) {
				body, _ = io.ReadAll(r.Body)
				return response(http.StatusCreated), nil
			})
			if !e.RecordToolOutcomeLog(completion(), tc.trace) {
				t.Fatal("completion was not queued")
			}
			e.sendBatch(context.Background(), <-e.queue)
			got := firstPartyRecordAttrMap(firstPartyFirstRecord(t, body))
			for _, key := range []string{"kei.trace_session.id", "kei.agent_run.id", "kei.agent_run.parent_id"} {
				if want, ok := tc.want[key]; ok && got[key] != want {
					t.Fatalf("%s = %q, want %q", key, got[key], want)
				}
				if _, ok := tc.want[key]; !ok {
					if _, present := got[key]; present {
						t.Fatalf("%s must not ship", key)
					}
				}
			}
		})
	}
}
