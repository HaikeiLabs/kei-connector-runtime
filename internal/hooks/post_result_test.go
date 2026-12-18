package hooks

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func intPtr(v int) *int       { return &v }
func int64Ptr(v int64) *int64 { return &v }

// TestClaudePostResult: the result a Claude Code post callback establishes
// carries only bounded values: an exit status parsed from the documented
// "Exit code N" first line, a timeout marker, the interrupt flag and
// duration_ms. Nothing of the error text itself is kept.
func TestClaudePostResult(t *testing.T) {
	tests := []struct {
		name string
		in   ToolInput
		want *postResult
	}{
		{"success with duration", ToolInput{EventName: "PostToolUse", DurationMs: int64Ptr(12)}, &postResult{DurationMs: int64Ptr(12)}},
		{"success without duration", ToolInput{EventName: "PostToolUse"}, &postResult{}},
		{"non-zero exit", ToolInput{EventName: "PostToolUseFailure", Error: "Exit code 2\nls: /nonexistent: secret-raw-error", DurationMs: int64Ptr(40)}, &postResult{ExitCode: intPtr(2), DurationMs: int64Ptr(40)}},
		{"timeout", ToolInput{EventName: "PostToolUseFailure", Error: "Exit code 143\nCommand timed out after 2m 0s\nsecret-raw-error"}, &postResult{ExitCode: intPtr(143), TimedOut: true}},
		{"timeout without exit line", ToolInput{EventName: "PostToolUseFailure", Error: "Command timed out after 2m 0s"}, &postResult{TimedOut: true}},
		{"interrupt", ToolInput{EventName: "PostToolUseFailure", Error: "secret-raw-error", IsInterrupt: true}, &postResult{Interrupted: true}},
		{"bare failure, no exit line", ToolInput{EventName: "PostToolUseFailure", Error: "spawn /bin/sh ENOENT secret-raw-error"}, &postResult{}},
		{"exit line not first", ToolInput{EventName: "PostToolUseFailure", Error: "secret-raw-error\nExit code 3"}, &postResult{}},
		{"exit code is not a number", ToolInput{EventName: "PostToolUseFailure", Error: "Exit code two"}, &postResult{}},
		{"negative duration dropped", ToolInput{EventName: "PostToolUse", DurationMs: int64Ptr(-1)}, &postResult{}},
		{"pre event has no result", ToolInput{EventName: "PreToolUse", DurationMs: int64Ptr(5)}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := claudePostResult(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				gotJSON, _ := json.Marshal(got)
				wantJSON, _ := json.Marshal(tc.want)
				t.Fatalf("claudePostResult = %s, want %s", gotJSON, wantJSON)
			}
		})
	}
}

// TestClaudePostToolUseFailureSpoolsResultWithoutErrorText: the post record
// of a failed Claude Code call carries the result, and the spool never holds
// the raw error text.
func TestClaudePostToolUseFailureSpoolsResultWithoutErrorText(t *testing.T) {
	records := runClaudeEvents(t,
		`{"tool_name":"Bash","tool_input":{"command":"ls /nonexistent"},"session_id":"s-fail","tool_use_id":"tu1","hook_event_name":"PreToolUse"}`,
		`{"tool_name":"Bash","tool_input":{"command":"ls /nonexistent"},"session_id":"s-fail","tool_use_id":"tu1","hook_event_name":"PostToolUseFailure","error":"Exit code 2\nls: /nonexistent: secret-raw-error","is_interrupt":false,"duration_ms":4187}`,
	)
	post := lastRecordWithPhase(t, records, "post")
	if string(post["failed"]) != "true" {
		t.Errorf("failed = %s, want true", post["failed"])
	}
	if got := string(post["result"]); got != `{"exit_code":2,"duration_ms":4187}` {
		t.Errorf("result = %s, want {\"exit_code\":2,\"duration_ms\":4187}", got)
	}
	for _, rec := range records {
		raw, _ := json.Marshal(rec)
		if bytes.Contains(raw, []byte("secret-raw-error")) || bytes.Contains(raw, []byte("Exit code")) {
			t.Fatalf("spool record carries raw error text: %s", raw)
		}
	}
}

// TestClaudePostToolUseSpoolsSuccessResult: a successful Claude Code call's
// post record carries a result with its duration.
func TestClaudePostToolUseSpoolsSuccessResult(t *testing.T) {
	records := runClaudeEvents(t,
		`{"tool_name":"Read","tool_input":{"file_path":"a.txt"},"session_id":"s-ok","tool_use_id":"tu1","hook_event_name":"PreToolUse"}`,
		`{"tool_name":"Read","tool_input":{"file_path":"a.txt"},"session_id":"s-ok","tool_use_id":"tu1","hook_event_name":"PostToolUse","tool_response":{"content":"secret-result"},"duration_ms":3}`,
	)
	post := lastRecordWithPhase(t, records, "post")
	if got := string(post["result"]); got != `{"duration_ms":3}` {
		t.Errorf("result = %s, want {\"duration_ms\":3}", got)
	}
	for _, rec := range records {
		if _, ok := rec["result"]; ok && string(rec["phase"]) != `"post"` {
			t.Errorf("a %s record carries a result", rec["phase"])
		}
	}
}

// TestCodexPostToolUseSpoolsSuccessResult: Codex fires PostToolUse only after
// a successful call, so its post record carries a (success) result.
func TestCodexPostToolUseSpoolsSuccessResult(t *testing.T) {
	var spool bytes.Buffer
	cfg := Config{AppendAudit: func(b []byte) error { spool.Write(b); spool.WriteByte('\n'); return nil }}
	payload := `{"session_id":"s-codex","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"git status"},"tool_response":"secret-result","tool_use_id":"call_1"}`
	ReportPermissions([]string{"codex", "--harness", "h-codex"}, strings.NewReader(payload), &bytes.Buffer{}, cfg)
	rec := decodeRecords(t, spool.String())
	post := lastRecordWithPhase(t, rec, "post")
	if got := string(post["result"]); got != `{}` {
		t.Errorf("codex post result = %q, want {}", got)
	}
}

// TestOpenCodePostHasNoResult: OpenCode's after callback does not say
// whether the call succeeded, so its post record carries no result and the
// collector sends no outcome for it.
func TestOpenCodePostHasNoResult(t *testing.T) {
	var spool bytes.Buffer
	cfg := Config{AppendAudit: func(b []byte) error { spool.Write(b); spool.WriteByte('\n'); return nil }}
	payload := `{"phase":"post","tool_name":"bash","session_id":"ses_1","tool_use_id":"call_1","tool_input":{"command":"git status"},"duration_ms":9}`
	ReportPermissions([]string{"opencode", "--harness", "h-oc"}, strings.NewReader(payload), &bytes.Buffer{}, cfg)
	post := lastRecordWithPhase(t, decodeRecords(t, spool.String()), "post")
	if r, ok := post["result"]; ok {
		t.Errorf("opencode post record carries result %s", r)
	}
}

func runClaudeEvents(t *testing.T, events ...string) []map[string]json.RawMessage {
	t.Helper()
	var spool bytes.Buffer
	cfg := Config{
		RuntimeStateDir: t.TempDir(),
		AppendAudit:     func(b []byte) error { spool.Write(b); spool.WriteByte('\n'); return nil },
	}
	for _, ev := range events {
		ReportPermissions([]string{"claude", "--harness", "h-claude"}, strings.NewReader(ev), &bytes.Buffer{}, cfg)
	}
	return decodeRecords(t, spool.String())
}

func decodeRecords(t *testing.T, spool string) []map[string]json.RawMessage {
	t.Helper()
	var out []map[string]json.RawMessage
	for _, line := range strings.Split(strings.TrimSpace(spool), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]json.RawMessage
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("spool line %q: %v", line, err)
		}
		out = append(out, rec)
	}
	return out
}

func lastRecordWithPhase(t *testing.T, recs []map[string]json.RawMessage, phase string) map[string]json.RawMessage {
	t.Helper()
	for i := len(recs) - 1; i >= 0; i-- {
		if string(recs[i]["phase"]) == `"`+phase+`"` {
			return recs[i]
		}
	}
	t.Fatalf("no %s record in %d records", phase, len(recs))
	return nil
}
