package run

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// TestRunRecordsTheCommand: every run records the program's name, allowed or
// refused, and nothing else of the command line in plain text.
func TestRunRecordsTheCommand(t *testing.T) {
	const matching, other = "TOKEN=kei://connectors/connector-1/token", "TOKEN=kei://connectors/connector-2/token"
	tests := []struct {
		outcome  string
		env      string
		resolver testRunResolver
	}{
		{"success", matching, testRunResolver{value: "secret"}},
		{"credential_reference_mismatch", other, testRunResolver{value: "secret"}},
		{"unresolved_reference", matching, testRunResolver{err: errors.New("missing")}},
		{"credential_reference_missing", "TOKEN=plain", testRunResolver{}},
	}
	for _, tc := range tests {
		t.Run(tc.outcome, func(t *testing.T) {
			var records [][]byte
			cfg := Config{AppendAudit: func(record []byte) error { records = append(records, record); return nil }}
			runCommand([]string{"--connector", "connector-1", "--", "tool", "private-argument"}, io.Discard, io.Discard, cfg,
				[]string{tc.env}, tc.resolver, func(string, []string, []string) int { return 0 })
			if len(records) != 1 {
				t.Fatalf("%d records, want 1", len(records))
			}
			var got struct{ Command, Outcome string }
			if err := json.Unmarshal(records[0], &got); err != nil {
				t.Fatal(err)
			}
			if got.Command != "tool" || got.Outcome != tc.outcome {
				t.Errorf("command %q, outcome %q", got.Command, got.Outcome)
			}
			if strings.Contains(string(records[0]), "private-argument") {
				t.Errorf("the argument is in plain text: %s", records[0])
			}
		})
	}
}
