package shellpolicy

import (
	"reflect"
	"strings"
	"testing"
)

func hasCandidate(cands [][]string, want []string) bool {
	for _, c := range cands {
		if len(c) >= len(want) && reflect.DeepEqual(c[:len(want)], want) {
			return true
		}
	}
	return false
}

// CandidateCommands finds every word sequence a shell could run from a line
// the parser refuses, so a deny target written anywhere in it is found.
func TestCandidateCommandsFindsCommandsAnywhereInTheLine(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want []string
	}{
		{"command substitution", "echo $(rm -rf /tmp/x)", []string{"rm", "-rf", "/tmp/x"}},
		{"backticks", "echo `rm -rf y`", []string{"rm", "-rf", "y"}},
		{"after a glob stage", "ls *.go; git push --force", []string{"git", "push", "--force"}},
		{"absolute path", "/bin/rm -rf y > out", []string{"rm", "-rf", "y"}},
		{"quote splitting", `"r"m -rf y > out`, []string{"rm", "-rf", "y"}},
		{"backslash splitting", `r\m -rf y > out`, []string{"rm", "-rf", "y"}},
		{"subshell", "(cd x && rm -rf y) > out", []string{"rm", "-rf", "y"}},
		{"inside double quotes", `echo "$(git push --force)"`, []string{"git", "push", "--force"}},
		{"newline inside quotes", "echo 'a\nb' && rm -rf y", []string{"rm", "-rf", "y"}},
		{"tab separated", "rm\t-rf\ty > out", []string{"rm", "-rf", "y"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cands := CandidateCommands(tc.raw)
			if !hasCandidate(cands, tc.want) {
				t.Fatalf("CandidateCommands(%q) = %q; want a candidate starting %q", tc.raw, cands, tc.want)
			}
		})
	}
}

// Words are not glued across separators, so "rm" ending one command and
// "-rf" starting the next never form rm -rf.
func TestCandidateCommandsKeepsSeparatorsApart(t *testing.T) {
	if cands := CandidateCommands("echo rm; -rf x > out"); hasCandidate(cands, []string{"rm", "-rf"}) {
		t.Fatalf("candidates %q glued words across ;", cands)
	}
}

// The scan is bounded by the parser's input limit.
func TestCandidateCommandsRespectsTheInputLimit(t *testing.T) {
	if cands := CandidateCommands(strings.Repeat("a ", MaxCommandBytes)); cands != nil {
		t.Fatalf("oversized input produced %d candidates; want none", len(cands))
	}
}
