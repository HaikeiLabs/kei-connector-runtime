package hooks

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// SP8 (eng spec spawned-harness-subagent §10): a harness marks its records as
// spawned only if it passes its environment to the hook process, so the hook
// sees the three KEI_PARENT_* variables (§3). These tests run each harness's
// real-shape hook payload through the rendered hook command twice — once with
// the parent variables set, once without — and require the spawned_by field
// to appear and to disappear, with the rest of the record byte for byte
// today's output. The per-harness evidence for "the harness really passes its
// environment" is in docs/harness-hook-environments.md.
var spawnedEnvFixtures = []struct {
	kind    string
	fixture string
}{
	{"claude", filepath.Join("testdata", "hooks", "claude", "pre-tool-use.json")},
	{"codex", filepath.Join("testdata", "hooks", "codex", "pre-tool-use.json")},
	{"cursor", filepath.Join("testdata", "hooks", "cursor", "pre-tool-use.json")},
	{"opencode", filepath.Join("testdata", "hooks", "opencode", "tool-execute-before.json")},
}

// runHookForSpool runs the rendered hook command for kind on input with the
// three parent variables set from env (nil entries mean unset) and returns
// the spooled record. The hook must exit zero and write nothing to stdout.
func runHookForSpool(t *testing.T, kind string, input []byte, env map[string]string) []byte {
	t.Helper()
	for _, name := range []string{"KEI_PARENT_INSTALLATION_ID", "KEI_PARENT_TRACE_SESSION_ID", "KEI_PARENT_AGENT_RUN_ID"} {
		if value, ok := env[name]; ok {
			if value == "" {
				if err := os.Unsetenv(name); err != nil {
					t.Fatal(err)
				}
			} else {
				t.Setenv(name, value)
			}
		}
	}
	var spool bytes.Buffer
	cfg := Config{RuntimeStateDir: t.TempDir(), AppendAudit: func(record []byte) error {
		spool.Write(record)
		spool.WriteByte('\n')
		return nil
	}}
	var stdout, stderr bytes.Buffer
	if code := Run([]string{kind}, bytes.NewReader(input), &stdout, &stderr, cfg); code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Fatalf("hook wrote deciding output: %q", stdout.String())
	}
	lines := strings.Split(strings.TrimSpace(spool.String()), "\n")
	if len(lines) != 1 || lines[0] == "" {
		t.Fatalf("want exactly one spooled record, got %q", spool.String())
	}
	return []byte(lines[0])
}

// withoutSpawnedBy drops the spawned_by field from one record so the rest can
// be compared byte for byte with the no-environment output.
func withoutSpawnedBy(t *testing.T, record []byte) string {
	t.Helper()
	var event map[string]any
	if err := json.Unmarshal(record, &event); err != nil {
		t.Fatalf("record %q: %v", record, err)
	}
	delete(event, "spawned_by")
	rest, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return string(rest)
}

func TestHookPayloadWithParentEnvironmentSpawnsSpawnedBy(t *testing.T) {
	env := map[string]string{
		"KEI_PARENT_INSTALLATION_ID":  testParentInstallation,
		"KEI_PARENT_TRACE_SESSION_ID": testParentSession,
		"KEI_PARENT_AGENT_RUN_ID":     testParentRun,
	}
	for _, tc := range spawnedEnvFixtures {
		t.Run(tc.kind, func(t *testing.T) {
			input, err := os.ReadFile(tc.fixture)
			if err != nil {
				t.Fatalf("%s: %v", tc.fixture, err)
			}
			record := runHookForSpool(t, tc.kind, input, env)
			var event permissionEvent
			if err := json.Unmarshal(record, &event); err != nil {
				t.Fatalf("record %q: %v", record, err)
			}
			if event.SpawnedBy == nil {
				t.Fatalf("the %s record carries no spawned_by field: %s", tc.kind, record)
			}
			if event.SpawnedBy.InstallationID != testParentInstallation ||
				event.SpawnedBy.TraceSessionID != testParentSession ||
				event.SpawnedBy.AgentRunID != testParentRun {
				t.Fatalf("spawned_by = %+v, want the three parent variables", event.SpawnedBy)
			}
			// Everything except spawned_by must be today's output.
			fallback := runHookForSpool(t, tc.kind, input, map[string]string{
				"KEI_PARENT_INSTALLATION_ID":  "",
				"KEI_PARENT_TRACE_SESSION_ID": "",
				"KEI_PARENT_AGENT_RUN_ID":     "",
			})
			got := withoutObservedAt(t, []byte(withoutSpawnedBy(t, record)))
			if got != withoutObservedAt(t, fallback) {
				t.Fatalf("the parent environment changed the record beyond spawned_by:\n got %s\nwant %s", got, withoutObservedAt(t, fallback))
			}
		})
	}
}

func TestHookPayloadWithoutParentEnvironmentIsTodaysOutput(t *testing.T) {
	for _, tc := range spawnedEnvFixtures {
		t.Run(tc.kind, func(t *testing.T) {
			input, err := os.ReadFile(tc.fixture)
			if err != nil {
				t.Fatalf("%s: %v", tc.fixture, err)
			}
			record := runHookForSpool(t, tc.kind, input, map[string]string{
				"KEI_PARENT_INSTALLATION_ID":  "",
				"KEI_PARENT_TRACE_SESSION_ID": "",
				"KEI_PARENT_AGENT_RUN_ID":     "",
			})
			want, err := os.ReadFile(strings.TrimSuffix(tc.fixture, ".json") + ".golden.jsonl")
			if err != nil {
				t.Fatalf("%s: %v", strings.TrimSuffix(tc.fixture, ".json")+".golden.jsonl", err)
			}
			if got := withoutObservedAt(t, record); got != withoutObservedAt(t, bytes.TrimRight(want, "\n")) {
				t.Fatalf("fallback record:\n got %s\nwant %s", got, withoutObservedAt(t, bytes.TrimRight(want, "\n")))
			}
			if strings.Contains(string(record), "spawned_by") {
				t.Fatalf("the record carries a spawned_by field without the parent variables: %s", record)
			}
		})
	}
}
