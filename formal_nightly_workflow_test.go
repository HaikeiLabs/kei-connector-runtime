package connectorruntime

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// nightlyProblems checks what keeps the nightly job safe in a public
// repository: no trigger that a fork can pull, a runner without cloud access,
// a time limit, and a read-only token.
func nightlyProblems(workflow string) []string {
	var out []string
	if m := regexp.MustCompile(`(?m)^  (pull_request\w*|push|merge_group|issue_comment|workflow_run):`).FindString(workflow); m != "" {
		out = append(out, "runs on"+m)
	}
	for _, m := range regexp.MustCompile(`(?m)^    runs-on: *(.*)$`).FindAllStringSubmatch(workflow, -1) {
		if m[1] != "kei-docker-ci" {
			out = append(out, "runs on runner "+m[1])
		}
	}
	jobs := strings.Count(workflow, "\n    runs-on:")
	if jobs == 0 || strings.Count(workflow, "\n    timeout-minutes:") != jobs {
		out = append(out, "a job has no timeout-minutes")
	}
	if !strings.Contains(workflow, "\npermissions:\n  contents: read\n\n") || strings.Contains(workflow, "secrets.") {
		out = append(out, "has more than a read-only token")
	}
	return out
}

func TestNightlyFuzzStaysOffForkCode(t *testing.T) {
	workflow := readReleaseFile(t, filepath.Join(".github", "workflows", "nightly-fuzz.yaml"))
	if problems := nightlyProblems(workflow); len(problems) != 0 {
		t.Fatal(problems)
	}
	for name, change := range map[string][2]string{
		"pull request trigger":        {"\n  workflow_dispatch:\n", "\n  workflow_dispatch:\n  pull_request:\n"},
		"target pull request trigger": {"\n  workflow_dispatch:\n", "\n  workflow_dispatch:\n  pull_request_target:\n"},
		"deploy runner":               {"runs-on: kei-docker-ci", "runs-on: kei-eks-deploy"},
		"no time limit":               {"    timeout-minutes: 120 # more than the limits of all steps together\n", ""},
		"write token":                 {"contents: read", "contents: write"},
	} {
		broken := strings.Replace(workflow, change[0], change[1], 1)
		if broken == workflow || len(nightlyProblems(broken)) == 0 {
			t.Errorf("not caught: %s", name)
		}
	}
}
