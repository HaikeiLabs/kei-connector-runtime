package diagnostics

import (
	"context"
	"testing"
)

func TestFirstPartyDecisionRecordCarriesAllowlistedFields(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)
	cases := []FirstPartyDecision{
		{Harness: HarnessClaudeCode, ToolName: "shell", Decision: "permit"},
		{Harness: HarnessCodex, ToolName: "shell", Decision: "deny", ReasonCode: "policy_deny", DenySource: "policy", SyntaxCode: "command_substitution"},
		{Harness: HarnessOpenCode, Decision: "deny", ReasonCode: "tool_not_registered", DenySource: "registry"},
		{Harness: HarnessPi, ToolName: "shell", Decision: "unmatched", ReasonCode: "no_matching_policy", DenySource: "policy"},
	}
	for _, decision := range cases {
		if !e.RecordDecisionLog(decision) {
			t.Fatalf("valid decision was not queued: %+v", decision)
		}
		e.sendBatch(context.Background(), <-e.queue)
	}
	sent := bodies()
	if len(sent) != len(cases) {
		t.Fatalf("sent %d batches for %d decisions", len(sent), len(cases))
	}
	for i, raw := range sent {
		wire := decodeFirstPartyBatch(t, raw)
		records := wire.ResourceLogs[0].ScopeLogs[0].LogRecords
		if len(records) != 1 {
			t.Fatalf("case %d: sent %d records", i, len(records))
		}
		record := records[0]
		body := record.Body.StringValue
		attrs := map[string]string{}
		for _, attr := range record.Attributes {
			attrs[attr.Key] = attr.Value.StringValue
		}
		if body != string(cases[i].Harness)+".policy_decision" {
			t.Errorf("case %d: body = %q", i, body)
		}
		if attrs["event.name"] != "policy_decision" {
			t.Errorf("case %d: event.name = %q", i, attrs["event.name"])
		}
		if attrs["event.phase"] != "completed" {
			t.Errorf("case %d: event.phase = %q", i, attrs["event.phase"])
		}
		if attrs["kei.harness.name"] != string(cases[i].Harness) {
			t.Errorf("case %d: kei.harness.name = %q", i, attrs["kei.harness.name"])
		}
		if attrs["policy.decision"] != cases[i].Decision {
			t.Errorf("case %d: policy.decision = %q", i, attrs["policy.decision"])
		}
		if attrs["policy.reason_code"] != cases[i].ReasonCode {
			t.Errorf("case %d: policy.reason_code = %q, want %q", i, attrs["policy.reason_code"], cases[i].ReasonCode)
		}
		if attrs["policy.deny_source"] != cases[i].DenySource {
			t.Errorf("case %d: policy.deny_source = %q, want %q", i, attrs["policy.deny_source"], cases[i].DenySource)
		}
		if attrs["policy.syntax_code"] != cases[i].SyntaxCode {
			t.Errorf("case %d: policy.syntax_code = %q, want %q", i, attrs["policy.syntax_code"], cases[i].SyntaxCode)
		}
		if attrs["operation.outcome"] != "" || attrs["error.code"] != "" {
			t.Errorf("case %d: decision record carries outcome or error attributes: %v", i, attrs)
		}
		if cases[i].Decision == "permit" && (attrs["policy.reason_code"] != "" || attrs["policy.deny_source"] != "" || attrs["policy.syntax_code"] != "") {
			t.Errorf("case %d: permit carries deny fields: %v", i, attrs)
		}
		if cases[i].Decision == "deny" && record.SeverityText != "WARN" {
			t.Errorf("case %d: deny severity = %q", i, record.SeverityText)
		}
		if cases[i].Decision != "deny" && record.SeverityText != "INFO" {
			t.Errorf("case %d: non-deny severity = %q", i, record.SeverityText)
		}
	}
}

func TestFirstPartyDecisionRecordOmitsCodesOutsideVocabulary(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)
	// Runtime-only codes are not in the shared diagnostics vocabulary: they
	// are omitted, never translated, and the decision still ships.
	omittedKeyByCase := []string{"policy.reason_code", "policy.deny_source", "policy.syntax_code"}
	dropped := []FirstPartyDecision{
		{Harness: HarnessPi, ToolName: "shell", Decision: "deny", ReasonCode: "agent_mismatch", DenySource: "policy"},
		{Harness: HarnessPi, ToolName: "shell", Decision: "deny", ReasonCode: "policy_deny", DenySource: "unknown_source"},
		{Harness: HarnessPi, ToolName: "shell", Decision: "deny", ReasonCode: "policy_deny", DenySource: "policy", SyntaxCode: "regex"},
	}
	for _, decision := range dropped {
		if !e.RecordDecisionLog(decision) {
			t.Fatalf("valid decision was not queued: %+v", decision)
		}
		e.sendBatch(context.Background(), <-e.queue)
	}
	sent := bodies()
	for i, raw := range sent {
		wire := decodeFirstPartyBatch(t, raw)
		record := wire.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
		for _, attr := range record.Attributes {
			if attr.Key == omittedKeyByCase[i] {
				t.Errorf("case %d: shipped out-of-vocabulary attribute %s=%q", i, attr.Key, attr.Value.StringValue)
			}
		}
		if record.Body.StringValue != "pi.policy_decision" || len(record.Attributes) < 5 {
			t.Errorf("case %d: decision did not ship its core fields: body=%q attrs=%d", i, record.Body.StringValue, len(record.Attributes))
		}
	}
}

func TestFirstPartyDecisionRecordGates(t *testing.T) {
	e, _ := captureFirstPartyBodies(t)
	cases := []struct {
		name     string
		decision FirstPartyDecision
	}{
		{name: "unknown harness", decision: FirstPartyDecision{Harness: HarnessCursor, Decision: "permit"}},
		{name: "empty harness", decision: FirstPartyDecision{Decision: "permit"}},
		{name: "empty decision", decision: FirstPartyDecision{Harness: HarnessPi}},
		{name: "unknown decision", decision: FirstPartyDecision{Harness: HarnessPi, Decision: "allowed"}},
		{name: "invalid tool name", decision: FirstPartyDecision{Harness: HarnessPi, ToolName: "1starts-with-digit", Decision: "permit"}},
	}
	for _, tc := range cases {
		if e.RecordDecisionLog(tc.decision) {
			t.Errorf("%s: invalid decision was queued: %+v", tc.name, tc.decision)
		}
	}
	if len(e.queue) != 0 {
		t.Fatalf("gated decisions were queued: %d", len(e.queue))
	}
}

func TestFirstPartyPolicyCheckErrorRecord(t *testing.T) {
	e, bodies := captureFirstPartyBodies(t)
	if !e.RecordPolicyCheckErrorLog(HarnessCodex, "shell") {
		t.Fatal("valid check error was not queued")
	}
	e.sendBatch(context.Background(), <-e.queue)
	raw := bodies()[0]
	wire := decodeFirstPartyBatch(t, raw)
	record := wire.ResourceLogs[0].ScopeLogs[0].LogRecords[0]
	attrs := map[string]string{}
	for _, attr := range record.Attributes {
		attrs[attr.Key] = attr.Value.StringValue
	}
	if record.Body.StringValue != "codex.policy_check_error" {
		t.Errorf("body = %q", record.Body.StringValue)
	}
	if attrs["event.name"] != "policy_check_error" || attrs["event.phase"] != "error" || attrs["operation.outcome"] != "error" || attrs["error.category"] != "authorization_runtime" || attrs["error.code"] != "local_policy_check_failed" || attrs["kei.harness.name"] != "codex" || attrs["kei.tool.name"] != "shell" {
		t.Fatalf("check error attrs = %v", attrs)
	}
	if record.SeverityText != "ERROR" {
		t.Errorf("severity = %q", record.SeverityText)
	}
	if attrs["policy.decision"] != "" {
		t.Errorf("check error carries policy.decision: %q", attrs["policy.decision"])
	}
}

func TestFirstPartyPolicyCheckErrorGates(t *testing.T) {
	e, _ := captureFirstPartyBodies(t)
	if e.RecordPolicyCheckErrorLog(HarnessCursor, "shell") {
		t.Error("unknown harness check error was queued")
	}
	if e.RecordPolicyCheckErrorLog(HarnessPi, "1bad") {
		t.Error("invalid tool name check error was queued")
	}
}
