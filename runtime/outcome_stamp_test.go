package runtime

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// harnessLine builds a Claude Code hook spool record with the given phase,
// native decision and extra fields (a JSON fragment, may be empty).
func harnessLine(phase, decision, extra string) string {
	line := `{"schema":"kei.harness-tool-event/v1","event_class":"harness_tool","harness_id":"agent-7","harness_kind":"claude","harness_session_id":"s-1","tool_use_id":"tu-1","phase":"` + phase + `","tool":"shell","args_digest":"sha256:abc","native_decision":"` + decision + `","observed_at":"2026-12-17T12:00:00Z"`
	if extra != "" {
		line += "," + extra
	}
	return line + "}"
}

func outcomeFeatures(names ...string) *CatalogFeatures {
	var f CatalogFeatures
	f.Set(names)
	return &f
}

// wireOutcome is the outcome_v1 part of a record as the flush mapper sends
// it: missing keys are "".
type wireOutcome struct {
	Outcome, ErrorCategory, ErrorCode, DurationMs string
}

func outcomeOf(t *testing.T, record any) wireOutcome {
	t.Helper()
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return wireOutcome{
		Outcome: string(m["outcome"]), ErrorCategory: string(m["error_category"]),
		ErrorCode: string(m["error_code"]), DurationMs: string(m["duration_ms"]),
	}
}

// TestHarnessOutcomeRows covers every row of docs/outcome-vocabulary.md
// that a hook record can carry, through the batch stamp and the harness
// audit flush mapper, for a catalog that advertises outcome_v1.
func TestHarnessOutcomeRows(t *testing.T) {
	tests := []struct {
		name string
		line string
		want wireOutcome
	}{
		{"deny", harnessLine("decision", "deny", ""), wireOutcome{`"denied"`, `"policy"`, "", ""}},
		{"permission reply denied", harnessLine("permission_reply", "denied", ""), wireOutcome{`"denied"`, `"policy"`, "", ""}},
		{"success", harnessLine("post", "executed", `"result":{"duration_ms":12}`), wireOutcome{`"success"`, "", "", "12"}},
		{"non-zero exit", harnessLine("post", "executed", `"failed":true,"result":{"exit_code":2,"duration_ms":40}`), wireOutcome{`"error"`, `"tool"`, `"execution_failed"`, "40"}},
		{"timeout", harnessLine("post", "executed", `"failed":true,"result":{"exit_code":143,"timed_out":true,"duration_ms":120000}`), wireOutcome{`"error"`, `"timeout"`, `"timeout"`, "120000"}},
		{"cancel", harnessLine("post", "executed", `"failed":true,"result":{"interrupted":true}`), wireOutcome{`"cancelled"`, "", `"cancelled"`, ""}},
		{"unknown error", harnessLine("post", "executed", `"failed":true,"result":{"duration_ms":7}`), wireOutcome{`"error"`, `"internal"`, `"unknown"`, "7"}},
		{"no completion observed: post without result", harnessLine("post", "executed", ""), wireOutcome{}},
		{"no completion observed: pre", harnessLine("pre", "unknown", ""), wireOutcome{}},
		{"no completion observed: allow decision", harnessLine("decision", "allow", ""), wireOutcome{}},
		{"stray wire keys on a pre record are dropped", harnessLine("pre", "unknown", `"outcome":"success","error_code":"x","error_category":"tool","duration_ms":1`), wireOutcome{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := parseBatch([]string{tc.line})
			NewTraceStamper(nil, outcomeFeatures(FeatureOutcomeV1)).stampBatch(&b)
			rec, ok := harnessAuditRecordFrom(b.harnessTool[0])
			if !ok {
				t.Fatalf("record rejected by the flush mapper: %s", b.harnessTool[0])
			}
			if got := outcomeOf(t, rec); got != tc.want {
				t.Fatalf("outcome fields = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// TestDecisionOutcomeRows: a socket decision record is a deny or no
// completion at all.
func TestDecisionOutcomeRows(t *testing.T) {
	deny := `{"span_id":"s1","invoked_at":"2026-12-17T12:00:00Z","invoking_subject":"user:u","delegation_depth":0,"agent_id":"a","framework":"agentware","tool_name":"t","resources_touched":[],"decision":"deny","reason_code":"no_matching_policy"}`
	allow := strings.Replace(deny, `"decision":"deny"`, `"decision":"allow"`, 1)
	b := parseBatch([]string{deny, allow})
	NewTraceStamper(nil, outcomeFeatures(FeatureOutcomeV1)).stampBatch(&b)
	if got, want := outcomeOf(t, b.decisions[0]), (wireOutcome{`"denied"`, `"policy"`, "", ""}); got != want {
		t.Errorf("deny: outcome fields = %+v, want %+v", got, want)
	}
	if got := outcomeOf(t, b.decisions[1]); got != (wireOutcome{}) {
		t.Errorf("allow: outcome fields = %+v, want none", got)
	}
}

// TestNoOutcomeWithoutOutcomeV1: without outcome_v1 (an older catalog, or
// one advertising only trace_ref_v1) no outcome field reaches either flush
// mapper, even from a record that carries stray wire keys.
func TestNoOutcomeWithoutOutcomeV1(t *testing.T) {
	lines := []string{
		harnessLine("decision", "deny", ""),
		harnessLine("post", "executed", `"failed":true,"result":{"exit_code":2,"duration_ms":40}`),
		harnessLine("post", "executed", `"outcome":"success","error_code":"x","error_category":"tool","duration_ms":1,"result":{}`),
		`{"span_id":"s1","invoked_at":"2026-12-17T12:00:00Z","invoking_subject":"user:u","delegation_depth":0,"agent_id":"a","framework":"agentware","tool_name":"t","resources_touched":[],"decision":"deny","outcome":"denied","error_category":"policy","duration_ms":3}`,
	}
	for _, features := range []*CatalogFeatures{nil, outcomeFeatures(), outcomeFeatures(FeatureTraceRefV1, FeatureSubagentFieldsV1)} {
		b := parseBatch(lines)
		NewTraceStamper(nil, features).stampBatch(&b)
		var stamper *TraceStamper
		stamper.stampBatch(&b) // a collector without a stamper
		for _, raw := range b.harnessTool {
			rec, ok := harnessAuditRecordFrom(raw)
			if !ok {
				t.Fatalf("record rejected: %s", raw)
			}
			if got := outcomeOf(t, rec); got != (wireOutcome{}) {
				t.Errorf("harness record without outcome_v1 carries %+v", got)
			}
		}
		for _, d := range b.decisions {
			if got := outcomeOf(t, d); got != (wireOutcome{}) {
				t.Errorf("decision without outcome_v1 carries %+v", got)
			}
		}
	}
}

// TestOutcomeStampNeverForwardsErrorText: a spool record carrying error text
// (which the hook never writes) cannot get it onto the wire.
func TestOutcomeStampNeverForwardsErrorText(t *testing.T) {
	line := harnessLine("post", "executed", `"failed":true,"error":"Exit code 2\nsecret-raw-error","result":{"exit_code":2,"error":"secret-raw-error"}`)
	b := parseBatch([]string{line})
	NewTraceStamper(nil, outcomeFeatures(FeatureOutcomeV1)).stampBatch(&b)
	rec, _ := harnessAuditRecordFrom(b.harnessTool[0])
	body, _ := json.Marshal(map[string]any{"records": []any{rec}})
	if bytes.Contains(body, []byte("secret-raw-error")) || bytes.Contains(body, []byte("Exit code")) {
		t.Fatalf("flush body carries raw error text: %s", body)
	}
	if got := outcomeOf(t, rec); got.ErrorCode != `"execution_failed"` {
		t.Fatalf("error_code = %s, want execution_failed", got.ErrorCode)
	}
}
