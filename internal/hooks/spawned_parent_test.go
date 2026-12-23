package hooks

import (
	"bytes"
	"encoding/json"
	"testing"
)

// The spawned harness's parent travels on three KEI_PARENT variables (eng
// spec spawned-harness-subagent §3): the SDK sets them before launching the
// child, and the hook spools them as the spawned_by field. Partial or
// malformed sets are ignored (§7), and the field never reaches a flushed
// record as itself — the daemon's collector turns it into the spawned
// linkage and drops it.

const (
	testParentInstallation = "018f1c22-3a4b-4c6d-8e9f-0a1b2c3d4e5f"
	testParentSession      = "0193f6a2-7c1e-7b3a-9d2e-4f8a1c2b3d4e"
	testParentRun          = "0193f6a2-7c1e-7f00-8a00-000000000001"
)

func spoolSpawnedBy(t *testing.T, args []string, env map[string]string) (permissionEvent, bool) {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	input := bytes.NewReader([]byte(`{"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"sess-child","tool_use_id":"tu-1"}`))
	var record []byte
	cfg := Config{AppendAudit: func(record []byte) error { return nil }}
	cfg.AppendAudit = func(data []byte) error {
		record = append([]byte(nil), data...)
		return nil
	}
	var stdout bytes.Buffer
	if code := ReportPermissions(args, input, &stdout, cfg); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if record == nil {
		t.Fatal("the hook spooled no record")
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(record, &raw); err != nil {
		t.Fatal(err)
	}
	var event permissionEvent
	if err := json.Unmarshal(record, &event); err != nil {
		t.Fatal(err)
	}
	_, present := raw["spawned_by"]
	return event, present
}

func TestHookSpoolsTheParentVariables(t *testing.T) {
	env := map[string]string{
		"KEI_PARENT_INSTALLATION_ID":  testParentInstallation,
		"KEI_PARENT_TRACE_SESSION_ID": testParentSession,
		"KEI_PARENT_AGENT_RUN_ID":     testParentRun,
	}
	event, present := spoolSpawnedBy(t, []string{"pi", "--harness", "h-1"}, env)
	if !present {
		t.Fatal("the record carries no spawned_by field")
	}
	if event.SpawnedBy == nil || event.SpawnedBy.InstallationID != testParentInstallation ||
		event.SpawnedBy.TraceSessionID != testParentSession || event.SpawnedBy.AgentRunID != testParentRun {
		t.Fatalf("spawned_by = %+v", event.SpawnedBy)
	}
}

func TestHookFlagsOverrideTheParentVariables(t *testing.T) {
	env := map[string]string{
		"KEI_PARENT_INSTALLATION_ID":  testParentInstallation,
		"KEI_PARENT_TRACE_SESSION_ID": testParentSession,
		"KEI_PARENT_AGENT_RUN_ID":     testParentRun,
	}
	args := []string{"pi", "--harness", "h-1",
		"--parent-installation", "018f1c22-3a4b-4c6d-8e9f-ffffffffffff",
		"--parent-trace-session", "0193f6a2-7c1e-7b3a-9d2e-ffffffffffff",
		"--parent-agent-run", "0193f6a2-7c1e-7f00-8a00-ffffffffffff"}
	event, present := spoolSpawnedBy(t, args, env)
	if !present {
		t.Fatal("the record carries no spawned_by field")
	}
	if event.SpawnedBy == nil || event.SpawnedBy.InstallationID != "018f1c22-3a4b-4c6d-8e9f-ffffffffffff" {
		t.Fatalf("spawned_by = %+v, want the flag values", event.SpawnedBy)
	}
}

func TestHookIgnoresPartialOrMalformedParents(t *testing.T) {
	full := map[string]string{
		"KEI_PARENT_INSTALLATION_ID":  testParentInstallation,
		"KEI_PARENT_TRACE_SESSION_ID": testParentSession,
		"KEI_PARENT_AGENT_RUN_ID":     testParentRun,
	}
	cases := []struct {
		name string
		env  map[string]string
	}{
		{"no variables", nil},
		{"installation only", map[string]string{"KEI_PARENT_INSTALLATION_ID": full["KEI_PARENT_INSTALLATION_ID"]}},
		{"session and run, no installation", map[string]string{
			"KEI_PARENT_TRACE_SESSION_ID": full["KEI_PARENT_TRACE_SESSION_ID"],
			"KEI_PARENT_AGENT_RUN_ID":     full["KEI_PARENT_AGENT_RUN_ID"],
		}},
		{"empty value", map[string]string{
			"KEI_PARENT_INSTALLATION_ID":  full["KEI_PARENT_INSTALLATION_ID"],
			"KEI_PARENT_TRACE_SESSION_ID": "",
			"KEI_PARENT_AGENT_RUN_ID":     full["KEI_PARENT_AGENT_RUN_ID"],
		}},
		{"malformed installation", map[string]string{
			"KEI_PARENT_INSTALLATION_ID":  "not-a-uuid",
			"KEI_PARENT_TRACE_SESSION_ID": full["KEI_PARENT_TRACE_SESSION_ID"],
			"KEI_PARENT_AGENT_RUN_ID":     full["KEI_PARENT_AGENT_RUN_ID"],
		}},
		{"malformed session", map[string]string{
			"KEI_PARENT_INSTALLATION_ID":  full["KEI_PARENT_INSTALLATION_ID"],
			"KEI_PARENT_TRACE_SESSION_ID": "00000000-0000-0000-0000-000000000000",
			"KEI_PARENT_AGENT_RUN_ID":     full["KEI_PARENT_AGENT_RUN_ID"],
		}},
		{"malformed run", map[string]string{
			"KEI_PARENT_INSTALLATION_ID":  full["KEI_PARENT_INSTALLATION_ID"],
			"KEI_PARENT_TRACE_SESSION_ID": full["KEI_PARENT_TRACE_SESSION_ID"],
			"KEI_PARENT_AGENT_RUN_ID":     "hello world",
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, present := spoolSpawnedBy(t, []string{"pi", "--harness", "h-1"}, tc.env)
			if present {
				t.Fatal("the record carries a spawned_by field it must not")
			}
		})
	}
}

func TestHookClaudeSubagentCarriesTheParent(t *testing.T) {
	env := map[string]string{
		"KEI_PARENT_INSTALLATION_ID":  testParentInstallation,
		"KEI_PARENT_TRACE_SESSION_ID": testParentSession,
		"KEI_PARENT_AGENT_RUN_ID":     testParentRun,
	}
	input := bytes.NewReader([]byte(`{"tool_name":"Bash","tool_input":{"command":"echo hi"},"session_id":"sess-child","tool_use_id":"tu-1","agent_id":"sub-a1","agent_type":"Explore","event_name":"PreToolUse"}`))
	var record []byte
	cfg := Config{AppendAudit: func(data []byte) error {
		record = append([]byte(nil), data...)
		return nil
	}}
	for k, v := range env {
		t.Setenv(k, v)
	}
	var stdout bytes.Buffer
	if code := ReportPermissions([]string{"claude", "--harness", "h-1"}, input, &stdout, cfg); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	if record == nil {
		t.Fatal("the hook spooled no record")
	}
	var event permissionEvent
	if err := json.Unmarshal(record, &event); err != nil {
		t.Fatal(err)
	}
	if event.SpawnedBy == nil || event.SpawnedBy.TraceSessionID != testParentSession {
		t.Fatalf("spawned_by = %+v, want the parent variables", event.SpawnedBy)
	}
	if event.AgentID != "sub-a1" {
		t.Fatalf("agent_id = %q", event.AgentID)
	}
}
