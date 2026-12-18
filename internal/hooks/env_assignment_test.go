package hooks

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Environment assignments before a command are not its executable, and their
// values must not reach the spool, the pending-call state file, or the
// resources sent to the catalog.
func TestHookNeverRecordsEnvironmentAssignments(t *testing.T) {
	const value = "fake-value"
	commands := map[string]struct{ command, argv0 string }{
		"plain":            {"NAME=" + value + " tool --flag", "tool"},
		"quoted, spaces":   {`NAME="a ` + value + `" tool --flag`, "tool"},
		"assignment only":  {"NAME=" + value, ""},
		"separate command": {"NAME=" + value + "; tool --flag", "tool"},
		"subshell":         {"(NAME=" + value + " tool --flag)", "tool"},
	}
	claude := func(t *testing.T, name, command string) string {
		t.Helper()
		fields := map[string]any{"hook_event_name": name, "session_id": "s1"}
		if command != "" {
			fields["tool_use_id"], fields["tool_name"] = "tu1", "Bash"
			fields["tool_input"] = map[string]any{"command": command}
		}
		return mustJSON(t, fields)
	}
	for name, tc := range commands {
		for kind, sequence := range map[string][]string{
			"claude ran":              {"PreToolUse", "PostToolUse"},
			"claude failed":           {"PreToolUse", "PostToolUseFailure"},
			"claude asked":            {"PreToolUse", "PermissionRequest", "PostToolUse"},
			"claude denied":           {"PreToolUse", "PermissionDenied"},
			"claude denied by a rule": {"PreToolUse", "Stop"},
			"claude ended":            {"PreToolUse", "SessionEnd"},
			"codex":                   {"pre", "post"},
			"opencode":                {"pre", "post"},
			"cursor":                  {"pre", "post"},
		} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				stateDir := t.TempDir()
				var spool [][]byte
				cfg := Config{RuntimeStateDir: stateDir, AppendAudit: func(record []byte) error {
					spool = append(spool, bytes.Clone(record))
					return nil
				}}
				harness, _, _ := strings.Cut(kind, " ")
				for _, step := range sequence {
					var event string
					switch {
					case harness != "claude":
						event = mustJSON(t, map[string]any{"phase": step, "session_id": "s1", "tool_use_id": "tu1", "tool_name": "bash", "tool_input": map[string]any{"command": tc.command}})
					case step == "Stop" || step == "SessionEnd":
						event = claude(t, step, "")
					default:
						event = claude(t, step, tc.command)
					}
					if code := ReportPermissions([]string{harness, "--harness", "h-test"}, strings.NewReader(event), &bytes.Buffer{}, cfg); code != 0 {
						t.Fatalf("exit = %d", code)
					}
					if state, err := os.ReadFile(filepath.Join(stateDir, claudeDecisionFile)); err == nil && bytes.Contains(state, []byte(value)) {
						t.Errorf("after %s the state file holds an assignment's value", step)
					}
				}
				if len(spool) < len(sequence) {
					t.Fatalf("got %d records for %v", len(spool), sequence)
				}
				for _, raw := range spool {
					var ev permissionEvent
					if err := json.Unmarshal(raw, &ev); err != nil {
						t.Fatal(err)
					}
					if bytes.Contains(raw, []byte(value)) || bytes.Contains(raw, []byte("NAME")) {
						t.Errorf("%s/%s record holds the assignment: argv0=%q resources=%q", ev.Phase, ev.NativeDecision, ev.Argv0, ev.ResourcesTouched)
					}
					if ev.Argv0 != tc.argv0 {
						t.Errorf("%s/%s argv0 = %q, want %q", ev.Phase, ev.NativeDecision, ev.Argv0, tc.argv0)
					}
				}
			})
		}
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
