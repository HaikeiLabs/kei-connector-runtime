// Package statecleanup removes files that kei-proxy left in its runtime state
// directory and no longer needs. The rules table names every file it may
// remove. Anything else stays: live state, lock files, the audit queue with
// its unsent records, and files it does not know.
package statecleanup

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// interval is the time between two sweeps.
const interval = time.Hour

// rule allows the removal of regular files directly in dir, a folder of the
// state directory, whose whole name matches and whose last write is older
// than maxAge.
type rule struct {
	dir    string
	name   *regexp.Regexp
	maxAge time.Duration
}

var rules = []rule{
	// Temp files of the atomic writers. A writer renames or removes its own
	// within moments; one that is an hour old belongs to a killed process.
	{".", regexp.MustCompile(`\A(claude-decisions\.tmp-|active-skills\.tmp-|\.sessions\.json\.|\.harness-resync-)[0-9]+\z`), time.Hour},
	{"policy", regexp.MustCompile(`\A\.policy-state-[0-9]+\z`), time.Hour},
	// One empty file per session that was shown the sign-in notice. Only its
	// time is read, and only for the notice's 30-minute limit.
	{"nudge", regexp.MustCompile(`\A([0-9a-f]{64}|\.nobody)\z`), 24 * time.Hour},
}

// result counts what one sweep did.
type result struct {
	files, failed int
	bytes         int64
}

// afterRemove runs after each removal; tests replace it to stop a sweep part
// way.
var afterRemove = func() {}

// Start sweeps stateDir at once and then every hour, until ctx ends or stop
// is called. stop returns when the running sweep has ended. Only the process
// that claimed stateDir may call Start. A stateDir that is a link is never
// swept; Start logs that once.
func Start(ctx context.Context, stateDir string) (stop func()) {
	if info, err := os.Lstat(filepath.Clean(stateDir)); err == nil && info.Mode()&fs.ModeSymlink != 0 {
		slog.Warn("runtime_state_not_cleaned", "dir", stateDir,
			"reason", "the state directory is a symbolic link, and the cleaner never follows links",
			"hint", "set KEI_RUNTIME_STATE_DIR to the real directory to have old files removed")
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			if r := sweep(ctx, stateDir, time.Now()); r.files > 0 || r.failed > 0 {
				slog.Info("runtime_state_cleaned", "files", r.files, "bytes", r.bytes, "failed", r.failed)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// sweep applies every rule once. It stops between two files when ctx ends.
func sweep(ctx context.Context, stateDir string, now time.Time) result {
	var r result
	if stateDir == "" {
		return r
	}
	// Clean drops a trailing slash, which would make Lstat follow a link.
	root, err := openDir(os.Lstat, os.OpenRoot, filepath.Clean(stateDir))
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.failed++
		}
		return r
	}
	defer func() { _ = root.Close() }()
	for _, rule := range rules {
		rule.apply(ctx, root, now, &r)
	}
	return r
}

func (rule rule) apply(ctx context.Context, root *os.Root, now time.Time, r *result) {
	dir, err := openDir(root.Lstat, root.OpenRoot, rule.dir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			r.failed++
		}
		return
	}
	defer func() { _ = dir.Close() }()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		r.failed++
		return
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return
		}
		if !rule.name.MatchString(entry.Name()) {
			continue
		}
		// Lstat, so a link is seen as a link.
		info, err := dir.Lstat(entry.Name())
		if err != nil || !info.Mode().IsRegular() || now.Sub(info.ModTime()) <= rule.maxAge {
			continue
		}
		switch err := dir.Remove(entry.Name()); {
		case err == nil:
			r.files++
			r.bytes += info.Size()
			afterRemove()
		case !errors.Is(err, fs.ErrNotExist):
			r.failed++
		}
	}
}

// openDir opens the folder name, which must not be a link. The opened folder
// is compared with the one that was checked, so a link put there in between is
// refused too. A link reads as a folder that does not exist.
func openDir(lstat func(string) (fs.FileInfo, error), open func(string) (*os.Root, error), name string) (*os.Root, error) {
	checked, err := lstat(name)
	if err != nil {
		return nil, err
	}
	if !checked.IsDir() {
		return nil, fs.ErrNotExist
	}
	dir, err := open(name)
	if err != nil {
		return nil, err
	}
	opened, err := dir.Stat(".")
	if err != nil || !os.SameFile(checked, opened) {
		_ = dir.Close()
		return nil, fs.ErrNotExist
	}
	return dir, nil
}
