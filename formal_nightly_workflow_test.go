package connectorruntime

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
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
		"no time limit":               {"    timeout-minutes: 50 # below the 60 minutes of the runner\n", ""},
		"write token":                 {"contents: read", "contents: write"},
	} {
		broken := strings.Replace(workflow, change[0], change[1], 1)
		if broken == workflow || len(nightlyProblems(broken)) == 0 {
			t.Errorf("not caught: %s", name)
		}
	}
}

// nightlyStepProblems checks that the nightly job leaves nothing out: every
// fuzz target is in one step, every test step runs in one part of the matrix,
// and the last job is red unless every part has passed. A step whose part does
// not exist never runs, and GitHub reports no error. No step uses -race, because
// the runner has no C compiler. targets lists the
// fuzz functions with their packages, as in "./internal/sessionid FuzzStateFile".
// It reads one form only, the one of sampleNightly: the parts on one line, names
// without a hyphen, and the package right after "go test".
func nightlyStepProblems(workflow string, targets []string) []string {
	var out []string
	workflow = regexp.MustCompile(`(?m)^ *#.*\n`).ReplaceAllString(workflow, "")
	job := func(name string) string {
		_, rest, _ := strings.Cut(workflow, "\n  "+name+":\n")
		if next := regexp.MustCompile(`(?m)^  \w`).FindStringIndex(rest); next != nil {
			rest = rest[:next[0]]
		}
		return rest
	}

	fuzz := job("fuzz")
	var parts []string
	if m := regexp.MustCompile(`\n      matrix:\n        part: \[(.+)\]\n    steps:\n`).FindStringSubmatch(fuzz); m != nil {
		parts = strings.Split(m[1], ", ")
	}
	onePart := regexp.MustCompile(`(?m)^        if: \$\{\{ !cancelled\(\) && matrix\.part == '(\w+)' \}\}$`)
	stepsOf, found := map[string]int{}, map[string]int{}
	for _, step := range strings.Split(fuzz, "\n      - ")[1:] {
		if !strings.Contains(step, "go test ") {
			continue
		}
		name, _, _ := strings.Cut(step, "\n")
		m := onePart.FindStringSubmatch(step)
		switch {
		case m == nil:
			out = append(out, "not in exactly one part: "+name)
		case !slices.Contains(parts, m[1]):
			out = append(out, "in a part that the matrix does not have: "+name)
		default:
			stepsOf[m[1]]++
		}
		if strings.Contains(step, " -race") {
			out = append(out, "uses -race, but the runner has no C compiler: "+name)
		}
		pkg := "no package"
		if m := regexp.MustCompile(`go test (\S+) .*-fuzz `).FindStringSubmatch(step); m != nil {
			pkg = m[1]
		}
		for _, target := range regexp.MustCompile(`\bFuzz\w+`).FindAllString(step, -1) {
			found[pkg+" "+target]++
		}
	}
	for _, part := range parts {
		if stepsOf[part] == 0 {
			out = append(out, "a part without a test step: "+part)
		}
	}
	for _, target := range targets {
		if found[target] != 1 {
			out = append(out, fmt.Sprintf("in %d steps instead of one: %s", found[target], target))
		}
		delete(found, target)
	}
	for target := range found {
		out = append(out, "no such fuzz target: "+target)
	}

	complete := job("complete")
	for _, line := range []string{
		"    needs: fuzz\n",
		"    if: always() && github.repository == 'HaikeiLabs/kei-connector-runtime'\n",
		"          RESULT: ${{ needs.fuzz.result }}\n",
	} {
		if !strings.Contains(complete, line) {
			out = append(out, "the last job lacks: "+strings.TrimSpace(line))
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(complete), "\n          test \"$RESULT\" = success") {
		out = append(out, "the last job does not require success")
	}
	return out
}

// fuzzTargets lists the fuzz functions below the root of repo with their packages.
func fuzzTargets(t *testing.T, repo fs.FS) []string {
	t.Helper()
	var out []string
	err := fs.WalkDir(repo, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && name != "." && (strings.HasPrefix(entry.Name(), ".") || entry.Name() == "testdata") {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(name, "_test.go") {
			return nil
		}
		source, err := fs.ReadFile(repo, name)
		if err != nil {
			return err
		}
		pkg := path.Dir(name)
		if pkg != "." {
			pkg = "./" + pkg
		}
		for _, m := range regexp.MustCompile(`(?m)^func (Fuzz\w+)\(`).FindAllStringSubmatch(string(source), -1) {
			out = append(out, pkg+" "+m[1])
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) == 0 {
		t.Fatal("found no fuzz target")
	}
	return out
}

func TestFuzzTargetsNameTheirPackage(t *testing.T) {
	got := fuzzTargets(t, fstest.MapFS{
		"root_test.go":            {Data: []byte("func FuzzRoot(f *testing.F) {}\n")},
		"internal/a/a_test.go":    {Data: []byte("func FuzzA(f *testing.F) {}\n")},
		"internal/a/a.go":         {Data: []byte("func FuzzNoTest() {}\n")},
		".scratch/copy_test.go":   {Data: []byte("func FuzzCopy(f *testing.F) {}\n")},
		"testdata/sample_test.go": {Data: []byte("func FuzzSample(f *testing.F) {}\n")},
	})
	slices.Sort(got)
	if want := []string{". FuzzRoot", "./internal/a FuzzA"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestNightlyFuzzLeavesNothingOut(t *testing.T) {
	workflow := readReleaseFile(t, filepath.Join(".github", "workflows", "nightly-fuzz.yaml"))
	if problems := nightlyStepProblems(workflow, fuzzTargets(t, os.DirFS("."))); len(problems) != 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
}

// sampleNightly has the form of the nightly workflow. The broken variants use
// it, so that they do not depend on the steps and parts of the real one.
const sampleNightly = `jobs:
  fuzz:
    strategy:
      matrix:
        part: [one, two]
    steps:
      - uses: actions/checkout@v7

      - name: Root
        if: ${{ !cancelled() && matrix.part == 'one' }}
        run: go test . -run '^$' -fuzz '^FuzzRoot$' -fuzztime 1m

      - name: Loop
        if: ${{ !cancelled() && matrix.part == 'one' }}
        run: |
          for target in FuzzA FuzzB; do
            go test ./internal/a -run '^$' -fuzz "^$target\$" -fuzztime 1m || status=1
          done

      - name: Plans
        if: ${{ !cancelled() && matrix.part == 'two' }}
        run: go test ./internal/a -run '^TestPlans$' -count 1

  # A comment before the last job.
  complete:
    needs: fuzz
    if: always() && github.repository == 'HaikeiLabs/kei-connector-runtime'
    steps:
      - name: Check the result of the parts
        env:
          RESULT: ${{ needs.fuzz.result }}
        run: |
          test "$RESULT" = success
`

func TestNightlyStepProblemsAreFound(t *testing.T) {
	targets := []string{". FuzzRoot", "./internal/a FuzzA", "./internal/a FuzzB"}
	if problems := nightlyStepProblems(sampleNightly, targets); len(problems) != 0 {
		t.Fatal(strings.Join(problems, "\n"))
	}
	if problems := nightlyStepProblems(sampleNightly, append(targets, "./internal/a FuzzNew")); !slices.Equal(problems, []string{"in 0 steps instead of one: ./internal/a FuzzNew"}) {
		t.Errorf("a new fuzz target without a step: %q", problems)
	}

	_, step, _ := strings.Cut(sampleNightly, "      - name: Root\n")
	step, _, _ = strings.Cut(step, "      - name: Loop\n")
	step = "      - name: Root\n" + step
	_, complete, _ := strings.Cut(sampleNightly, "  complete:\n")
	for name, c := range map[string]struct {
		old, new string
		want     string
	}{
		"step deleted":              {step, "", "in 0 steps instead of one: . FuzzRoot"},
		"step twice":                {step, step + step, "in 2 steps instead of one: . FuzzRoot"},
		"wrong package":             {"go test . ", "go test ./internal/a ", "in 0 steps instead of one: . FuzzRoot"},
		"target gone from a loop":   {"FuzzA FuzzB", "FuzzA", "in 0 steps instead of one: ./internal/a FuzzB"},
		"target misspelled":         {"^FuzzRoot$", "^FuzzRoots$", "no such fuzz target: . FuzzRoots"},
		"part of a step misspelled": {"matrix.part == 'one'", "matrix.part == 'on'", "in a part that the matrix does not have: name: Root"},
		"step without a part":       {" && matrix.part == 'one'", "", "not in exactly one part: name: Root"},
		"race detector":             {"go test ./internal/a -run '^TestPlans$'", "go test -race ./internal/a -run '^TestPlans$'", "uses -race, but the runner has no C compiler: name: Plans"},
		"part not in the matrix":    {"[one, two]", "[one]", "in a part that the matrix does not have: name: Plans"},
		"part without a step":       {"[one, two]", "[one, two, three]", "a part without a test step: three"},
		"last job deleted":          {"  complete:\n" + complete, "", "the last job does not require success"},
		"last job waits for none":   {"    needs: fuzz\n", "", "the last job lacks: needs: fuzz"},
		"last job can be skipped":   {"if: always() && ", "if: ", "the last job lacks: if: always()"},
		"last job accepts anything": {`test "$RESULT" = success`, `test -n "$RESULT"`, "the last job does not require success"},
	} {
		broken := strings.Replace(sampleNightly, c.old, c.new, 1)
		if problems := strings.Join(nightlyStepProblems(broken, targets), "\n"); broken == sampleNightly || !strings.Contains(problems, c.want) {
			t.Errorf("not caught: %s: %q", name, problems)
		}
	}
}
