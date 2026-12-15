package connectorruntime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const legacyChangelog = "# Changelog\n\n## Unreleased\n\n### Fixed: an old entry\n\nOld body.\n"

// changelogRepo builds a directory with a changelog, the changes README and
// the given fragments.
func changelogRepo(t *testing.T, changelog string, fragments map[string]string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "changes"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{"CHANGELOG.md": changelog, "changes/README.md": "# How to\n"}
	for name, body := range fragments {
		files["changes/"+name] = body
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func runChangelog(t *testing.T, root string, args ...string) (string, error) {
	t.Helper()
	script, err := filepath.Abs(filepath.Join("scripts", "changelog.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script, args...)
	cmd.Env = append(os.Environ(), "CHANGELOG_ROOT="+root)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestChangelogFragmentsAreValid is the CI check on the fragments in this
// repository.
func TestChangelogFragmentsAreValid(t *testing.T) {
	root, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := runChangelog(t, root, "check"); err != nil {
		t.Fatalf("changelog.sh check: %v\n%s", err, out)
	}
}

func TestChangelogCheckRejectsBadFragments(t *testing.T) {
	for _, tc := range []struct{ desc, name, body, want string }{
		{"no heading", "a.md", "Just text.\n", "first line"},
		{"unknown kind", "a.md", "### Tweaked: a thing\n", "first line"},
		{"no title", "a.md", "### Fixed: \n", "first line"},
		{"empty", "a.md", "", "first line"},
		{"version heading", "a.md", "### Fixed: x\n\n## proxy-v9.9.9\n", "'## '"},
		{"bad name", "My Change.md", "### Fixed: x\n", "name"},
		{"not markdown", "a.txt", "### Fixed: x\n", "name"},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			root := changelogRepo(t, legacyChangelog, map[string]string{tc.name: tc.body})
			out, err := runChangelog(t, root, "check")
			if err == nil || !strings.Contains(out, tc.want) || !strings.Contains(out, tc.name) {
				t.Fatalf("check = %v, %q; want a failure naming %q and %q", err, out, tc.name, tc.want)
			}
			if _, err := runChangelog(t, root, "collect", "1.2.3"); err == nil {
				t.Fatal("collect accepted a fragment that check rejects")
			}
			if got := readReleaseFile(t, filepath.Join(root, "CHANGELOG.md")); got != legacyChangelog {
				t.Fatalf("a failed collect changed CHANGELOG.md:\n%s", got)
			}
		})
	}
}

func TestChangelogCollect(t *testing.T) {
	root := changelogRepo(t, legacyChangelog, map[string]string{
		"b-second.md": "### Fixed: second\n\nB body.\n\n\n",
		"a-first.md":  "### Added: first\n\nA body with `code` & \\backslash.", // no final newline
	})
	if out, err := runChangelog(t, root, "collect", "1.2.3"); err != nil {
		t.Fatalf("collect: %v\n%s", err, out)
	}
	// The undated "Unreleased" entries predate fragments and were mostly
	// released already, so the first collection renames their heading.
	want := "# Changelog\n\n## proxy-v1.2.3\n\n" +
		"### Added: first\n\nA body with `code` & \\backslash.\n\n" +
		"### Fixed: second\n\nB body.\n\n" +
		"## Earlier changes\n\n### Fixed: an old entry\n\nOld body.\n"
	if got := readReleaseFile(t, filepath.Join(root, "CHANGELOG.md")); got != want {
		t.Fatalf("CHANGELOG.md =\n%s\nwant\n%s", got, want)
	}
	left, err := filepath.Glob(filepath.Join(root, "changes", "*"))
	if err != nil || len(left) != 1 || filepath.Base(left[0]) != "README.md" {
		t.Fatalf("changes/ after collect = %v (%v), want only README.md", left, err)
	}

	// The next release goes above the last one.
	if err := os.WriteFile(filepath.Join(root, "changes", "c.md"), []byte("### Changed: third\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := runChangelog(t, root, "collect", "1.2.3"); err == nil {
		t.Fatalf("collect accepted a version that is already in the changelog: %s", out)
	}
	if out, err := runChangelog(t, root, "collect", "1.3.0"); err != nil {
		t.Fatalf("collect: %v\n%s", err, out)
	}
	want = strings.Replace(want, "## proxy-v1.2.3", "## proxy-v1.3.0\n\n### Changed: third\n\n## proxy-v1.2.3", 1)
	if got := readReleaseFile(t, filepath.Join(root, "CHANGELOG.md")); got != want {
		t.Fatalf("CHANGELOG.md =\n%s\nwant\n%s", got, want)
	}
}

func TestChangelogCollectWithoutFragmentsChangesNothing(t *testing.T) {
	root := changelogRepo(t, legacyChangelog, nil)
	if out, err := runChangelog(t, root, "collect", "1.2.3"); err != nil {
		t.Fatalf("collect: %v\n%s", err, out)
	}
	if got := readReleaseFile(t, filepath.Join(root, "CHANGELOG.md")); got != legacyChangelog {
		t.Fatalf("CHANGELOG.md changed:\n%s", got)
	}
}

func TestChangelogRejectsBadArguments(t *testing.T) {
	root := changelogRepo(t, legacyChangelog, map[string]string{"a.md": "### Fixed: x\n"})
	for _, args := range [][]string{nil, {"nope"}, {"collect"}, {"collect", "v1.2.3"}, {"collect", "1.2"}} {
		if out, err := runChangelog(t, root, args...); err == nil {
			t.Errorf("changelog.sh %v succeeded: %s", args, out)
		}
	}
}
