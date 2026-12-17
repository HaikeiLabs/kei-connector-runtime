package hooks

import (
	"bytes"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
)

// When the harness gives no session ID, the hook uses the parent pid. The
// spool record says so, so the daemon's session resolver marks the session
// pid_fallback and never persists it: pids are reused.
func TestHookMarksPIDFallbackSessions(t *testing.T) {
	cases := []struct {
		name       string
		kind       string
		input      string
		wantSource string
	}{
		{name: "codex without a session id", kind: "codex", input: `{"tool_name":"shell","tool_input":{"command":"ls"}}`, wantSource: "pid_fallback"},
		{name: "codex with a session id", kind: "codex", input: `{"tool_name":"shell","tool_input":{"command":"ls"},"session_id":"native-1"}`},
		{name: "claude event without a session id", kind: "claude", input: `{"tool_name":"Bash","tool_input":{"command":"ls"},"tool_use_id":"tu1","hook_event_name":"PreToolUse"}`, wantSource: "pid_fallback"},
		{name: "claude event with a session id", kind: "claude", input: `{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"native-2","tool_use_id":"tu1","hook_event_name":"PreToolUse"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var spool bytes.Buffer
			cfg := Config{RuntimeStateDir: t.TempDir(), AppendAudit: func(record []byte) error {
				spool.Write(record)
				spool.WriteByte('\n')
				return nil
			}}
			var stdout bytes.Buffer
			if code := ReportPermissions([]string{tc.kind, "--harness", "h-test"}, strings.NewReader(tc.input), &stdout, cfg); code != 0 {
				t.Fatalf("exit %d", code)
			}
			lines := strings.Split(strings.TrimSpace(spool.String()), "\n")
			if len(lines) == 0 || lines[0] == "" {
				t.Fatal("no spool record")
			}
			for _, line := range lines {
				var rec struct {
					HarnessSessionID string `json:"harness_session_id"`
					SessionSource    string `json:"session_source"`
				}
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatalf("spool line %s: %v", line, err)
				}
				if rec.SessionSource != tc.wantSource {
					t.Fatalf("session_source = %q, want %q (%s)", rec.SessionSource, tc.wantSource, line)
				}
				if tc.wantSource != "" && rec.HarnessSessionID != strconv.Itoa(os.Getppid()) {
					t.Fatalf("pid fallback harness_session_id = %q, want the parent pid", rec.HarnessSessionID)
				}
			}
		})
	}
}
