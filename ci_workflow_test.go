package connectorruntime

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestWorkflowsSupportMergeQueue guards what a merge queue on main needs. The
// queue waits for the required checks on its own merge_group event, so if CI
// stopped running there, every queued pull request would time out unmerged.
func TestWorkflowsSupportMergeQueue(t *testing.T) {
	ci := readReleaseFile(t, filepath.Join(".github", "workflows", "ci.yaml"))
	for _, want := range []string{
		"\n  merge_group:\n    types: [checks_requested]\n",
		// The check names that the main ruleset requires.
		"\n    name: Build and test\n",
		"\n    name: Same-container runtime smoke test\n",
		// Each queue entry has its own ref, and only pull requests cancel.
		"\n  group: ci-${{ github.workflow }}-${{ github.ref }}\n",
		"\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("ci.yaml missing %q", want)
		}
	}
	// A skipped job reports success, so a condition could let a queue entry
	// merge untested.
	if m := regexp.MustCompile(`(?m)^    if:.*$`).FindString(ci); m != "" {
		t.Errorf("ci.yaml has a job-level condition %q; a required job must always run", m)
	}

	release := readReleaseFile(t, filepath.Join(".github", "workflows", "release.yaml"))
	if strings.Contains(release, "merge_group") {
		t.Error("release.yaml must not run for merge queue entries")
	}
}

// TestImagesComeFromAMirror: the CI runners have no Docker Hub login, and its
// limit for pulls without one stops the job before any test runs.
func TestImagesComeFromAMirror(t *testing.T) {
	ci := readReleaseFile(t, filepath.Join(".github", "workflows", "ci.yaml"))
	images := regexp.MustCompile(`(?m)^\s+(?:container|image):\s*(\S+)`).FindAllStringSubmatch(ci, -1)
	bases := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(readReleaseFile(t, "Dockerfile"), -1)
	if len(images) != 1 || len(bases) != 2 {
		t.Fatalf("found %d job images and %d base images, want 1 and 2", len(images), len(bases))
	}
	for _, m := range append(images, bases...) {
		if !strings.HasPrefix(m[1], "public.ecr.aws/docker/library/") {
			t.Errorf("%s does not come from public.ecr.aws/docker/library", m[1])
		}
	}
}
