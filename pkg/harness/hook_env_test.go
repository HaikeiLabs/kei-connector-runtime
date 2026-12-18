package harness

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func TestHookNeverRecordsEnvironmentAssignments(t *testing.T) {
	const value = "fake-value"
	for command, want := range map[string]string{
		"NAME=" + value + " tool --flag":        "tool",
		`NAME="a ` + value + `" tool --flag`:    "tool",
		"NAME=$(get " + value + ") tool --flag": "",
	} {
		input, err := json.Marshal(map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": command}})
		if err != nil {
			t.Fatal(err)
		}
		r := &captureRecorder{}
		if err := (ClaudeCodeAdapter{}).Hook(context.Background(), r, Harness{ID: "h-1", Kind: ClaudeCode}, strings.NewReader(string(input)), io.Discard); err != nil {
			t.Fatal(err)
		}
		event, err := json.Marshal(r.event)
		if err != nil {
			t.Fatal(err)
		}
		if r.event.Argv0 != want || strings.Contains(string(event), value) {
			t.Errorf("command %q: argv0 = %q, want %q", command, r.event.Argv0, want)
		}
	}
}
