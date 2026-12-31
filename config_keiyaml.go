package connectorruntime

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// serveKeiYAML holds the two runtime values serve may take from kei.yaml.
type serveKeiYAML struct {
	ControlPlaneURL string
	RuntimeToken    string
}

// serveKeiYAMLMaxBytes bounds how much of kei.yaml serve reads. A config with
// a token and a URL is a few hundred bytes.
const serveKeiYAMLMaxBytes = 1 << 20

// serveKeiYAMLPath is the file `kei setup` and `kei connect` write, resolved
// from the user's home directory the same way the kei CLI does. ok is false
// when the home directory cannot be resolved, which leaves serve on the
// environment as before.
func serveKeiYAMLPath() (path string, ok bool) {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", false
	}
	return filepath.Join(home, ".config", "kei.yaml"), true
}

// applyServeConfigFile fills cfg from kei.yaml when the environment has no
// runtime settings: both KEI_RUNTIME_TOKEN and KEI_RUNTIME_CONTROL_PLANE_URL
// empty and KEI_RUNTIME_TOKEN_SOURCE empty. The two file values are taken as
// a pair, so serve never sends the saved token to a different server than the
// saved URL. The values go into the returned Config only, never into the
// process environment, and every later validation runs on them unchanged.
// Other commands never call this: they keep reading only the environment.
func applyServeConfigFile(cfg Config, euid int) (Config, error) {
	if cfg.RuntimeToken != "" || cfg.RuntimeControlPlaneURL != "" || cfg.RuntimeTokenSource != "" {
		return cfg, nil
	}
	path, ok := serveKeiYAMLPath()
	if !ok {
		return cfg, nil
	}
	values, err := loadServeKeiYAML(path, euid)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	if values.RuntimeToken == "" && values.ControlPlaneURL == "" {
		// A usable file with neither key: nothing to take, as if no file.
		return cfg, nil
	}
	if values.RuntimeToken == "" || values.ControlPlaneURL == "" {
		return cfg, fmt.Errorf("%s has only one of runtime_token and control_plane_url; set both keys, or run kei setup again", path)
	}
	cfg.RuntimeToken = values.RuntimeToken
	cfg.RuntimeControlPlaneURL = values.ControlPlaneURL
	slog.Info("serve_config_source", "source", "kei.yaml", "path", path)
	return cfg, nil
}

// loadServeKeiYAML opens path, checks the open file is safe to read, and
// parses the two runtime values from it. The checks run on the open file, so
// the path cannot be swapped between check and read. A file that is unsafe or
// unusable is an error naming the path and the fix; the file's text is never
// in an error.
func loadServeKeiYAML(path string, euid int) (serveKeiYAML, error) {
	// O_NONBLOCK so a FIFO (or another special file) at the path fails the
	// regular-file check below instead of blocking the open. Regular files
	// read exactly as before.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return serveKeiYAML{}, err
		}
		if errors.Is(err, fs.ErrPermission) {
			return serveKeiYAML{}, fmt.Errorf("%s could not be read: run chmod 600 %s", path, path)
		}
		return serveKeiYAML{}, fmt.Errorf("read %s: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return serveKeiYAML{}, fmt.Errorf("read %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return serveKeiYAML{}, fmt.Errorf("%s is not a regular file; move it aside, then run kei setup", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return serveKeiYAML{}, fmt.Errorf("%s is readable or writable by group or others; run chmod 600 %s", path, path)
	}
	if stat, ok := info.Sys().(*syscall.Stat_t); ok && stat.Uid != uint32(euid) {
		return serveKeiYAML{}, fmt.Errorf("%s is not owned by the current user; run chown %d %s", path, euid, path)
	}
	contents, err := io.ReadAll(io.LimitReader(f, serveKeiYAMLMaxBytes+1))
	if err != nil {
		return serveKeiYAML{}, fmt.Errorf("read %s: %w", path, err)
	}
	if len(contents) > serveKeiYAMLMaxBytes {
		return serveKeiYAML{}, fmt.Errorf("%s is larger than %d bytes; move the extra content out of it", path, serveKeiYAMLMaxBytes)
	}
	return parseServeKeiYAML(path, contents)
}

// parseServeKeiYAML reads flat `key: value` lines, the format kei setup
// writes: `#` comments, blank lines, values usually Go-quoted. Unknown keys
// are ignored, so a newer kei CLI does not break serve. Errors name the path,
// never the line text or a value.
func parseServeKeiYAML(path string, contents []byte) (serveKeiYAML, error) {
	var values serveKeiYAML
	for _, line := range strings.Split(string(contents), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, found := strings.Cut(line, ":")
		if !found {
			return serveKeiYAML{}, fmt.Errorf("%s has a config line that is not a key: value pair; fix it, or run kei setup again", path)
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if strings.HasPrefix(value, "\"") {
			decoded, err := strconv.Unquote(value)
			if err != nil {
				return serveKeiYAML{}, fmt.Errorf("%s has a config value with bad quoting; run kei setup again or fix the line", path)
			}
			value = decoded
		}
		switch key {
		case "control_plane_url":
			values.ControlPlaneURL = value
		case "runtime_token":
			values.RuntimeToken = value
		}
	}
	return values, nil
}
