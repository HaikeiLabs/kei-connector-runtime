package statecleanup

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

var now = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// put writes name under dir with the given age.
func put(t *testing.T, dir, name string, age time.Duration) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("data of "+name), 0o600); err != nil {
		t.Fatal(err)
	}
	setAge(t, path, age)
	return path
}

func setAge(t *testing.T, path string, age time.Duration) {
	t.Helper()
	if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
		t.Fatal(err)
	}
}

func exists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

const nudgeKey = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// TestSweepRemovesOnlyWhatTheRulesName is the rule table, one row per file.
func TestSweepRemovesOnlyWhatTheRulesName(t *testing.T) {
	const old = 90 * 24 * time.Hour
	tests := []struct {
		name string
		age  time.Duration
		want bool // still there after the sweep
	}{
		{"claude-decisions.tmp-2256406722", old, false},
		{"active-skills.tmp-12", old, false},
		{".sessions.json.4032139417", old, false},
		{".harness-resync-7", old, false},
		{"policy/.policy-state-991", old, false},
		{"claude-decisions.tmp-1", time.Hour + time.Second, false},
		{"nudge/" + nudgeKey, 24*time.Hour + time.Second, false},
		{"nudge/.nobody", old, false},

		// Too young: a write may still be running, or the notice limit holds.
		{"claude-decisions.tmp-2", time.Hour - time.Second, true},
		{"claude-decisions.tmp-3", 0, true},
		{"claude-decisions.tmp-4", -48 * time.Hour, true},
		{"nudge/" + strings.Repeat("a", 64), 23 * time.Hour, true},

		// Live state.
		{"sessions.json", old, true},
		{"claude-decisions.json", old, true},
		{"claude-decisions.lock", old, true},
		{"active-skills.json", old, true},
		{"active-skills.lock", old, true},
		{"harness-resync.json", old, true},
		{"connector-credentials.json.lock", old, true},
		{"policy/bundle.json", old, true},
		{"policy/bundle_v3.json", old, true},
		{"policy/state.json", old, true},
		{"policy/state.lock", old, true},
		{"policy/refresher.lock", old, true},
		{"policy/archive/20260101T000000.000000000Z-x/bundle.json", old, true},

		// The audit queue, unsent records included.
		{"audit/harness-tool.jsonl", old, true},
		{"audit/harness-tool.jsonl.0000000001", old, true},
		{"audit/harness-tool.jsonl.meta", old, true},
		{"audit/harness-tool.jsonl.state", old, true},
		{"audit/harness-tool.jsonl.lock", old, true},
		{"audit/harness-tool.jsonl.meta.tmp-5", old, true},

		// Unknown names, near misses and known names in the wrong folder.
		{"notes.txt", old, true},
		{"claude-decisions.tmp-", old, true},
		{"claude-decisions.tmp-12.bak", old, true},
		{"my-claude-decisions.tmp-12", old, true},
		{"claude-decisions.tmp-12\n", old, true},
		{"claude-decisions.tmp-abc", old, true},
		{"nudge/readme", old, true},
		{"nudge/claude-decisions.tmp-12", old, true},
		{"policy/claude-decisions.tmp-12", old, true},
		{"other/claude-decisions.tmp-12", old, true},
		{nudgeKey, old, true},
	}
	dir := t.TempDir()
	for _, tt := range tests {
		put(t, dir, tt.name, tt.age)
	}
	got := sweep(context.Background(), dir, now)
	wantRemoved := 0
	for _, tt := range tests {
		if exists(t, filepath.Join(dir, tt.name)) != tt.want {
			t.Errorf("%q aged %s: kept = %v, want %v", tt.name, tt.age, !tt.want, tt.want)
		}
		if !tt.want {
			wantRemoved++
			continue
		}
		if data, err := os.ReadFile(filepath.Join(dir, tt.name)); err != nil || string(data) != "data of "+tt.name {
			t.Errorf("%q changed: %q, %v", tt.name, data, err)
		}
	}
	if got.files != wantRemoved || got.bytes == 0 || got.failed != 0 {
		t.Errorf("sweep = %+v, want %d files, some bytes, no failure", got, wantRemoved)
	}
}

// TestSweepNeverFollowsLinks covers a link as a file, as a folder and as the
// state directory itself.
func TestSweepNeverFollowsLinks(t *testing.T) {
	outside := t.TempDir()
	target := put(t, outside, "claude-decisions.tmp-1", 48*time.Hour)
	outsideNudge := put(t, outside, nudgeKey, 48*time.Hour)

	dir := t.TempDir()
	fileLink := filepath.Join(dir, "claude-decisions.tmp-2")
	inside := put(t, dir, "claude-decisions.json", 48*time.Hour)
	insideLink := filepath.Join(dir, "claude-decisions.tmp-3")
	for link, to := range map[string]string{
		fileLink: target, insideLink: inside, filepath.Join(dir, "nudge"): outside,
	} {
		if err := os.Symlink(to, link); err != nil {
			t.Fatal(err)
		}
	}
	// A link's own time is now, so sweep as if three days had passed.
	got := sweep(context.Background(), dir, time.Now().Add(72*time.Hour))
	for _, path := range []string{target, outsideNudge, inside, fileLink, insideLink} {
		if !exists(t, path) {
			t.Errorf("%s was removed", path)
		}
	}
	if got.files != 0 {
		t.Errorf("sweep removed %d files", got.files)
	}

	stateLink := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(outside, stateLink); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{stateLink, stateLink + "/", stateLink + "/."} {
		if got := sweep(context.Background(), path, now); got != (result{}) || !exists(t, target) {
			t.Errorf("the linked state directory %s was swept: %+v", path, got)
		}
	}
	if got := sweep(context.Background(), outside+"/", now); got.files != 1 {
		t.Errorf("a real directory with a trailing slash: %+v, want 1 file", got)
	}
}

func TestSweepSkipsFoldersWithATempName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "claude-decisions.tmp-9")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	setAge(t, path, 48*time.Hour)
	if got := sweep(context.Background(), dir, now); got != (result{}) || !exists(t, path) {
		t.Errorf("sweep = %+v, folder kept = %v", got, exists(t, path))
	}
}

func TestSweepWithoutAStateDirectory(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	for _, dir := range []string{"", missing} {
		if got := sweep(context.Background(), dir, now); got != (result{}) {
			t.Errorf("sweep(%q) = %+v", dir, got)
		}
	}
	if exists(t, missing) {
		t.Error("sweep created the state directory")
	}
}

// TestSweepStoppedPartWayIsFinishedByTheNext stands for a crash between two
// removals: each removal is complete on its own.
func TestSweepStoppedPartWayIsFinishedByTheNext(t *testing.T) {
	dir := t.TempDir()
	first := put(t, dir, "claude-decisions.tmp-1", 48*time.Hour)
	second := put(t, dir, "nudge/"+nudgeKey, 48*time.Hour)
	queue := put(t, dir, "audit/harness-tool.jsonl", 48*time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	afterRemove = cancel
	defer func() { afterRemove = func() {} }()
	if got := sweep(ctx, dir, now); got.files != 1 {
		t.Fatalf("stopped sweep removed %d files, want 1", got.files)
	}
	afterRemove = func() {}
	if got := sweep(context.Background(), dir, now); got.files != 1 {
		t.Fatalf("next sweep removed %d files, want 1", got.files)
	}
	if exists(t, first) || exists(t, second) || !exists(t, queue) {
		t.Error("the two sweeps did not end in a clean directory with its queue")
	}
}

// TestConcurrentSweeps: a file another process removed first is not a failure.
func TestConcurrentSweeps(t *testing.T) {
	dir := t.TempDir()
	const files = 300
	for i := range files {
		put(t, dir, "claude-decisions.tmp-"+strings.Repeat("1", i%9+1)+string(rune('0'+i%10))+strings.Repeat("2", i/10), 48*time.Hour)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	results := make([]result, 4)
	for i := range results {
		wg.Go(func() { results[i] = sweep(context.Background(), dir, now) })
	}
	wg.Wait()
	total := 0
	for _, r := range results {
		total += r.files
		if r.failed != 0 {
			t.Errorf("sweep reported %d failures", r.failed)
		}
	}
	// Not equal: macOS can report one unlink as done to several callers.
	if total < len(entries) {
		t.Errorf("sweeps removed %d files in total, want at least %d", total, len(entries))
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("%d files left, %v", len(left), err)
	}
}

func TestStartSweepsAtOnceAndEveryHour(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		add := func(name string) string {
			path := filepath.Join(dir, name)
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			old := time.Now().Add(-2 * time.Hour)
			if err := os.Chtimes(path, old, old); err != nil {
				t.Fatal(err)
			}
			return path
		}
		first := add("claude-decisions.tmp-1")
		stop := Start(t.Context(), dir)
		synctest.Wait()
		if exists(t, first) {
			t.Error("Start did not sweep at once")
		}
		second := add("claude-decisions.tmp-2")
		time.Sleep(59 * time.Minute)
		synctest.Wait()
		if !exists(t, second) {
			t.Error("swept before the hour")
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if exists(t, second) {
			t.Error("not swept after an hour")
		}
		time.Sleep(3 * time.Hour) // nothing to remove: no log line
		stop()
		third := add("claude-decisions.tmp-3")
		time.Sleep(3 * time.Hour)
		synctest.Wait()
		if !exists(t, third) {
			t.Error("swept after stop")
		}
	})
	if n := strings.Count(logs.String(), "runtime_state_cleaned"); n != 2 {
		t.Errorf("%d summary lines, want 2:\n%s", n, logs.String())
	}
	if strings.Contains(logs.String(), "tmp-") {
		t.Errorf("the summary names files:\n%s", logs.String())
	}
}

// TestStartSaysOnceThatALinkIsNotCleaned: a linked state directory gets one
// warning at start and none per sweep; a real one gets none.
func TestStartSaysOnceThatALinkIsNotCleaned(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(t.TempDir(), "state")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		link: 1, link + "/": 1, dir: 0, dir + "/": 0, filepath.Join(dir, "none"): 0, "": 0,
	} {
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		synctest.Test(t, func(t *testing.T) {
			stop := Start(t.Context(), path)
			time.Sleep(5 * time.Hour)
			stop()
		})
		slog.SetDefault(previous)
		if n := strings.Count(logs.String(), "level=WARN msg=runtime_state_not_cleaned"); n != want {
			t.Errorf("%q: %d warnings, want %d:\n%s", path, n, want, logs.String())
		}
		if want == 1 && !strings.Contains(logs.String(), "symbolic link") {
			t.Errorf("the warning does not say why:\n%s", logs.String())
		}
	}
}
