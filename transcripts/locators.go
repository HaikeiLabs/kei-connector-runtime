package transcripts

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileSystem is the filesystem surface used by transcript locators. The
// default implementation uses the local operating system filesystem; callers
// can provide an implementation to isolate or virtualize all file access.
type FileSystem interface {
	ReadDir(name string) ([]fs.DirEntry, error)
	WalkDir(root string, fn fs.WalkDirFunc) error
	Stat(name string) (fs.FileInfo, error)
	ReadFile(name string) ([]byte, error)
	MkdirAll(path string, perm fs.FileMode) error
	WriteFile(name string, data []byte, perm fs.FileMode) error
}

type osFileSystem struct{}

func (osFileSystem) ReadDir(name string) ([]fs.DirEntry, error) { return os.ReadDir(name) }
func (osFileSystem) WalkDir(root string, fn fs.WalkDirFunc) error {
	return filepath.WalkDir(root, fn)
}
func (osFileSystem) Stat(name string) (fs.FileInfo, error)        { return os.Stat(name) }
func (osFileSystem) ReadFile(name string) ([]byte, error)         { return os.ReadFile(name) }
func (osFileSystem) MkdirAll(path string, perm fs.FileMode) error { return os.MkdirAll(path, perm) }
func (osFileSystem) WriteFile(name string, data []byte, perm fs.FileMode) error {
	return os.WriteFile(name, data, perm)
}

// LocatorDeps supplies paths and injectable environment, filesystem, and
// command dependencies to NewLocator. Nil callbacks use safe defaults where
// available; RunCmd is required only for OpenCode exports.
type LocatorDeps struct {
	HomeDir  string
	Cwd      string
	CacheDir string
	Getenv   func(string) string
	FS       FileSystem
	RunCmd   func(ctx context.Context, name string, args ...string) ([]byte, error)
}

// Locator locates a harness session transcript. An empty sessionID selects
// the most recent session for the current working directory. OpenCode returns
// an exported temporary file in CacheDir.
type Locator interface {
	Kind() string
	Locate(ctx context.Context, sessionID string) (string, error)
}

// NewLocator returns a locator for claude, codex, or opencode.
func NewLocator(kind string, deps LocatorDeps) (Locator, error) {
	if deps.FS == nil {
		deps.FS = osFileSystem{}
	}
	switch kind {
	case "claude":
		return claudeLocator{deps}, nil
	case "codex":
		return codexLocator{deps}, nil
	case "opencode":
		return opencodeLocator{deps}, nil
	default:
		return nil, fmt.Errorf("unknown harness %q (expected claude, codex, or opencode)", kind)
	}
}

func configDir(getenv func(string) string, key, home, fallback string) string {
	if getenv != nil {
		if dir := getenv(key); dir != "" {
			return dir
		}
	}
	return filepath.Join(home, fallback)
}

func encodeClaudeProjectDir(dir string) string {
	return strings.ReplaceAll(filepath.ToSlash(dir), "/", "-")
}

type claudeLocator struct{ deps LocatorDeps }

func (claudeLocator) Kind() string { return "claude" }
func (l claudeLocator) Locate(_ context.Context, sessionID string) (string, error) {
	projectDir := filepath.Join(configDir(l.deps.Getenv, "CLAUDE_CONFIG_DIR", l.deps.HomeDir, ".claude"), "projects", encodeClaudeProjectDir(l.deps.Cwd))
	if sessionID != "" {
		path := filepath.Join(projectDir, sessionID+".jsonl")
		if _, err := l.deps.FS.Stat(path); err != nil {
			return "", fmt.Errorf("no Claude Code session %q for %s", sessionID, l.deps.Cwd)
		}
		return path, nil
	}
	entries, err := l.deps.FS.ReadDir(projectDir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("no Claude Code sessions found for %s", l.deps.Cwd)
		}
		return "", fmt.Errorf("read Claude Code sessions for %s: %w", l.deps.Cwd, err)
	}
	var latest string
	var latestMod time.Time
	found := false
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		if !found || info.ModTime().After(latestMod) {
			latest, latestMod, found = filepath.Join(projectDir, entry.Name()), info.ModTime(), true
		}
	}
	if !found {
		return "", fmt.Errorf("no Claude Code sessions found for %s", l.deps.Cwd)
	}
	return latest, nil
}

type codexLocator struct{ deps LocatorDeps }

func (codexLocator) Kind() string { return "codex" }
func (l codexLocator) Locate(_ context.Context, sessionID string) (string, error) {
	sessionsDir := filepath.Join(configDir(l.deps.Getenv, "CODEX_HOME", l.deps.HomeDir, ".codex"), "sessions")
	var candidates []string
	walkErr := l.deps.FS.WalkDir(sessionsDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if d.IsDir() {
			return nil
		}
		if strings.HasPrefix(d.Name(), "rollout-") && strings.HasSuffix(d.Name(), ".jsonl") {
			candidates = append(candidates, path)
		}
		return nil
	})
	if walkErr != nil && !os.IsNotExist(walkErr) {
		return "", fmt.Errorf("list Codex sessions: %w", walkErr)
	}
	if len(candidates) == 0 {
		return "", fmt.Errorf("no Codex sessions found for %s", l.deps.Cwd)
	}
	var best string
	var bestMod time.Time
	found := false
	for _, path := range candidates {
		cwd, id, mod, ok := codexSessionMeta(l.deps.FS, path)
		if !ok {
			continue
		}
		if sessionID != "" {
			if id != sessionID && !strings.Contains(filepath.Base(path), sessionID) {
				continue
			}
		} else if cwd != l.deps.Cwd {
			continue
		}
		if !found || mod.After(bestMod) {
			best, bestMod, found = path, mod, true
		}
	}
	if !found {
		if sessionID != "" {
			return "", fmt.Errorf("no Codex session %q for %s", sessionID, l.deps.Cwd)
		}
		return "", fmt.Errorf("no Codex session for %s", l.deps.Cwd)
	}
	return best, nil
}

func codexSessionMeta(filesystem FileSystem, path string) (cwd, sessionID string, mod time.Time, ok bool) {
	content, err := filesystem.ReadFile(path)
	if err != nil {
		return "", "", time.Time{}, false
	}
	info, err := filesystem.Stat(path)
	if err != nil {
		return "", "", time.Time{}, false
	}
	line, err := bufio.NewReader(strings.NewReader(string(content))).ReadString('\n')
	if err != nil && err != io.EOF {
		return "", "", time.Time{}, false
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", time.Time{}, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &raw); err != nil {
		return "", "", time.Time{}, false
	}
	source := raw
	if payload, hasPayload := raw["payload"]; hasPayload {
		var nested map[string]json.RawMessage
		if json.Unmarshal(payload, &nested) == nil {
			source = nested
		}
	}
	cwd, sessionID = codexStringField(source, "cwd"), firstNonEmpty(codexStringField(source, "id"), codexStringField(source, "session_id"))
	return cwd, sessionID, info.ModTime(), true
}
func codexStringField(source map[string]json.RawMessage, key string) string {
	var value string
	if err := json.Unmarshal(source[key], &value); err != nil {
		return ""
	}
	return value
}
func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

type opencodeLocator struct{ deps LocatorDeps }

func (opencodeLocator) Kind() string { return "opencode" }

type opencodeSession struct {
	ID        string `json:"id"`
	Directory string `json:"directory"`
	Cwd       string `json:"cwd"`
	Time      int64  `json:"time"`
	CreatedAt string `json:"created_at"`
}

func (l opencodeLocator) Locate(ctx context.Context, sessionID string) (string, error) {
	if l.deps.RunCmd == nil {
		return "", fmt.Errorf("opencode export requires the opencode binary")
	}
	if sessionID == "" {
		sessionID = l.latestSessionForCwd(ctx)
		if sessionID == "" {
			return "", fmt.Errorf("no OpenCode session found for %s", l.deps.Cwd)
		}
	}
	if err := l.deps.FS.MkdirAll(l.deps.CacheDir, 0o700); err != nil {
		return "", fmt.Errorf("create export directory: %w", err)
	}
	out, err := l.deps.RunCmd(ctx, "opencode", "export", sessionID)
	if err != nil {
		return "", fmt.Errorf("opencode export %s: %w", sessionID, err)
	}
	path := filepath.Join(l.deps.CacheDir, "opencode-"+sessionID+".jsonl")
	if err := l.deps.FS.WriteFile(path, out, 0o600); err != nil {
		return "", fmt.Errorf("write opencode export: %w", err)
	}
	return path, nil
}
func (l opencodeLocator) latestSessionForCwd(ctx context.Context) string {
	out, err := l.deps.RunCmd(ctx, "opencode", "session", "list", "--format", "json")
	if err != nil {
		return ""
	}
	var sessions []opencodeSession
	if json.Unmarshal(out, &sessions) != nil {
		return ""
	}
	var best *opencodeSession
	for i := range sessions {
		s := &sessions[i]
		dir := s.Directory
		if dir == "" {
			dir = s.Cwd
		}
		if dir != l.deps.Cwd {
			continue
		}
		if best == nil || opencodeSessionTime(s) > opencodeSessionTime(best) {
			best = s
		}
	}
	if best == nil {
		return ""
	}
	return best.ID
}
func opencodeSessionTime(s *opencodeSession) int64 {
	if s.Time != 0 {
		return s.Time
	}
	if s.CreatedAt != "" {
		if t, err := time.Parse(time.RFC3339, s.CreatedAt); err == nil {
			return t.Unix()
		}
	}
	return 0
}
