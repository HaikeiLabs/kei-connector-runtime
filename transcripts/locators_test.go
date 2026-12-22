package transcripts

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLocatorFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func locator(t *testing.T, kind string, deps LocatorDeps) Locator {
	t.Helper()
	l, err := NewLocator(kind, deps)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestClaudeLocatorSessionAndLatest(t *testing.T) {
	home, cwd := t.TempDir(), "/home/test/project"
	dir := filepath.Join(home, ".claude", "projects", encodeClaudeProjectDir(cwd))
	old, latest := filepath.Join(dir, "old.jsonl"), filepath.Join(dir, "latest.jsonl")
	writeLocatorFixture(t, old, "old")
	writeLocatorFixture(t, latest, "latest")
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	deps := LocatorDeps{HomeDir: home, Cwd: cwd}
	got, err := locator(t, "claude", deps).Locate(context.Background(), "")
	if err != nil || got != latest {
		t.Fatalf("latest = %q, %v; want %q", got, err, latest)
	}
	got, err = locator(t, "claude", deps).Locate(context.Background(), "old")
	if err != nil || got != old {
		t.Fatalf("session = %q, %v; want %q", got, err, old)
	}
	if _, err := locator(t, "claude", deps).Locate(context.Background(), "missing"); err == nil || !strings.Contains(err.Error(), "no Claude Code session") {
		t.Fatalf("missing error = %v", err)
	}
}

func TestClaudeLocatorConfigOverride(t *testing.T) {
	custom, home, cwd := t.TempDir(), t.TempDir(), "/work"
	path := filepath.Join(custom, "projects", encodeClaudeProjectDir(cwd), "s.jsonl")
	writeLocatorFixture(t, path, "{}")
	l := locator(t, "claude", LocatorDeps{HomeDir: home, Cwd: cwd, Getenv: func(key string) string {
		if key == "CLAUDE_CONFIG_DIR" {
			return custom
		}
		return ""
	}})
	got, err := l.Locate(context.Background(), "")
	if err != nil || got != path {
		t.Fatalf("Locate = %q, %v; want %q", got, err, path)
	}
}

func TestCodexLocatorMatchesCwdAndSession(t *testing.T) {
	home, cwd := t.TempDir(), "/work/project"
	dir := filepath.Join(home, ".codex", "sessions", "2026", "10")
	match, other := filepath.Join(dir, "rollout-1.jsonl"), filepath.Join(dir, "rollout-2.jsonl")
	writeLocatorFixture(t, match, `{"type":"session_meta","payload":{"id":"s1","cwd":"`+cwd+`"}}`+"\n")
	writeLocatorFixture(t, other, `{"cwd":"/elsewhere","id":"s2"}`+"\n")
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(other, past, past); err != nil {
		t.Fatal(err)
	}
	deps := LocatorDeps{HomeDir: home, Cwd: cwd}
	got, err := locator(t, "codex", deps).Locate(context.Background(), "")
	if err != nil || got != match {
		t.Fatalf("cwd match = %q, %v; want %q", got, err, match)
	}
	got, err = locator(t, "codex", deps).Locate(context.Background(), "s1")
	if err != nil || got != match {
		t.Fatalf("session match = %q, %v; want %q", got, err, match)
	}
	if _, err := locator(t, "codex", deps).Locate(context.Background(), "absent"); err == nil || !strings.Contains(err.Error(), `no Codex session "absent"`) {
		t.Fatalf("missing error = %v", err)
	}
}

func TestCodexLocatorHomeOverride(t *testing.T) {
	custom, cwd := t.TempDir(), "/work"
	path := filepath.Join(custom, "sessions", "rollout-x.jsonl")
	writeLocatorFixture(t, path, `{"cwd":"/work","id":"x"}`)
	l := locator(t, "codex", LocatorDeps{HomeDir: t.TempDir(), Cwd: cwd, Getenv: func(key string) string {
		if key == "CODEX_HOME" {
			return custom
		}
		return ""
	}})
	got, err := l.Locate(context.Background(), "")
	if err != nil || got != path {
		t.Fatalf("Locate = %q, %v; want %q", got, err, path)
	}
}

type recordingFileSystem struct {
	FileSystem
	mkdirs int
	writes int
}

func (f *recordingFileSystem) MkdirAll(path string, perm os.FileMode) error {
	f.mkdirs++
	return f.FileSystem.MkdirAll(path, perm)
}
func (f *recordingFileSystem) WriteFile(path string, data []byte, perm os.FileMode) error {
	f.writes++
	return f.FileSystem.WriteFile(path, data, perm)
}

func TestOpenCodeLocatorUsesInjectedCommandAndFilesystem(t *testing.T) {
	cwd, cache := "/work/project", t.TempDir()
	var calls []string
	filesystem := &recordingFileSystem{FileSystem: osFileSystem{}}
	l := locator(t, "opencode", LocatorDeps{Cwd: cwd, CacheDir: cache, FS: filesystem, RunCmd: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "session" {
			return []byte(`[{"id":"older","directory":"` + cwd + `","time":10},{"id":"newest","directory":"` + cwd + `","time":20}]`), nil
		}
		return []byte(`{"session":"exported"}`), nil
	}})
	path, err := l.Locate(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(calls, ";") != "opencode session list --format json;opencode export newest" {
		t.Fatalf("calls = %v", calls)
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != `{"session":"exported"}` {
		t.Fatalf("export = %q, %v", content, err)
	}
	if filesystem.mkdirs != 1 || filesystem.writes != 1 {
		t.Fatalf("filesystem calls: mkdir=%d write=%d", filesystem.mkdirs, filesystem.writes)
	}
}

func TestOpenCodeLocatorExplicitSessionAndMissing(t *testing.T) {
	cache := t.TempDir()
	var got string
	l := locator(t, "opencode", LocatorDeps{Cwd: "/work", CacheDir: cache, RunCmd: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		got = strings.Join(args, " ")
		return []byte("content"), nil
	}})
	path, err := l.Locate(context.Background(), "s-1")
	if err != nil || got != "export s-1" {
		t.Fatalf("Locate = %q, %v; command %q", path, err, got)
	}
	if _, err := locator(t, "opencode", LocatorDeps{Cwd: "/work", RunCmd: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`[{"id":"x","directory":"/elsewhere"}]`), nil
	}}).Locate(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "no OpenCode session") {
		t.Fatalf("missing error = %v", err)
	}
}
