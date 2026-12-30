package sessionid

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
)

// Promise: every change reaches the file soon, a failed write leaves the last
// good file and is reported, and an older state never replaces a newer one.

func readState(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func wantOneFile(t *testing.T, dir string) {
	t.Helper()
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Errorf("%d files in the directory (%v), want 1: a temporary file is left", len(files), err)
	}
}

// setMode changes a directory's mode for one test. root ignores modes.
func setMode(t *testing.T, dir string, mode fs.FileMode) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory modes")
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
}

// Without a sync of the directory a power cut can bring the earlier file back.
// A directory that cannot be read can be written, but not synced.
func TestDirectorySyncErrorIsAFailedSave(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	sdk := mustResolve(t, r, sdkReq)
	waitForFile(t, r)
	setMode(t, dir, 0o300)
	if err := r.Save(); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("Save() = %v, want the error of the directory", err)
	}
	if a := mustResolve(t, r, reqA); a.TraceSessionID == sdk.TraceSessionID {
		t.Error("harness session A took over an ID, but the file may not be safe")
	}
	if _, ok := inFile(t, dir, c, reqA); !ok {
		t.Error("the file was not replaced: the sync came before the rename")
	}
}

func TestFailedWriteKeepsTheOldFile(t *testing.T) {
	t.Run("no temporary file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName)
		if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
		setMode(t, dir, 0o500)
		if err := writeAtomic(path, []byte("new")); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("writeAtomic() = %v, want the error", err)
		}
		if got := readState(t, path); got != "old" {
			t.Errorf("the file has %q", got)
		}
	})
	t.Run("no rename", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, FileName) // a directory with something in it
		if err := os.MkdirAll(filepath.Join(path, "x"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := writeAtomic(path, []byte("new")); err == nil {
			t.Error("the failed rename is not reported")
		}
		wantOneFile(t, dir)
	})
}

// A full disk: the write into the temporary file stops halfway. A second
// process with a limit on the file size stands in for the disk.
func TestHalfAWriteKeepsTheOldFile(t *testing.T) {
	const variable = "KEI_TEST_HALF_A_WRITE"
	if path := os.Getenv(variable); path != "" {
		if err := writeAtomic(path, bytes.Repeat([]byte("n"), 1<<20)); err == nil {
			t.Error("the write that stopped halfway is not reported")
		}
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", `ulimit -f 1; trap '' XFSZ; exec "$0" -test.run '^TestHalfAWriteKeepsTheOldFile$'`, os.Args[0])
	cmd.Env = append(os.Environ(), variable+"="+path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if got := readState(t, path); got != "old" {
		t.Errorf("the good file was replaced by %d bytes", len(got))
	}
	wantOneFile(t, dir)
}

func TestSaveAndCloseReportTheError(t *testing.T) {
	full := errors.New("disk full")
	r := openWithWriter(t, t.TempDir(), func(string, []byte) error { return full })
	if err := r.Save(); !errors.Is(err, full) {
		t.Errorf("Save() = %v", err)
	}
	if err := r.Err(); !errors.Is(err, full) {
		t.Errorf("Err() = %v", err)
	}
	for range 2 {
		if err := r.Close(); !errors.Is(err, full) {
			t.Errorf("Close() = %v", err)
		}
	}
}

// One save takes its copy of the map and waits. A later save writes first. The
// one that waited must not put its older copy over it.
func TestOlderStateNeverReplacesANewerOne(t *testing.T) {
	r := New()
	r.path, r.ttl = "in memory", time.Hour
	writes := 0
	r.write = func(string, []byte) error { writes++; return nil }
	mustResolve(t, r, reqA)

	r.writeMu.Lock()
	waiting := make(chan error, 1)
	go func() { waiting <- r.persist() }()
	eventually(t, "the first save to take its copy", func() bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		return r.seq == 1
	})
	r.mu.Lock()
	r.seq = 2 // the later save, done by whoever holds writeMu
	r.mu.Unlock()
	r.written = 2
	r.writeMu.Unlock()

	if err := <-waiting; err != nil || writes != 0 {
		t.Errorf("the older copy was written (%d writes, %v)", writes, err)
	}
	if err := r.persist(); err != nil || writes != 1 || r.written != 3 {
		t.Errorf("the next save: %d writes, number %d, %v; want 1 write, number 3", writes, r.written, err)
	}
}

func TestRunsAreSavedWithoutClose(t *testing.T) {
	for name, mint := range map[string]func(*Resolver, uuid.UUID, string) (uuid.UUID, error){
		"RunID": (*Resolver).RunID, "SpawnedRunID": (*Resolver).SpawnedRunID,
	} {
		t.Run(name, func(t *testing.T) {
			dir, c := t.TempDir(), newClock()
			r := mustOpen(t, dir, c)
			a := mustResolve(t, r, reqA).TraceSessionID
			waitForFile(t, r)
			run, err := mint(r, a, "subagent-1")
			if err != nil {
				t.Fatal(err)
			}
			eventually(t, "the run in the file", func() bool {
				beside, err := Load(dir, 30*day, c.now)
				if err != nil {
					t.Fatal(err)
				}
				got, ok := beside.LookupRun(a, "subagent-1")
				return ok && got == run
			})
		})
	}
}

// wakes returns r with a writer that never runs, so that the test sees who
// asks for a write.
func wakes(r *Resolver) (asked func() bool) {
	r.wake = make(chan struct{}, 1)
	return func() bool {
		select {
		case <-r.wake:
			return true
		default:
			return false
		}
	}
}

func TestOnlyAChangeAsksForAWrite(t *testing.T) {
	r := New()
	asked := wakes(r)
	a := mustResolve(t, r, reqA).TraceSessionID
	use := func() {
		t.Helper()
		mustResolve(t, r, reqA)
		mustResolve(t, r, sdkReq)
		if _, err := r.RunID(a, RootRun); err != nil {
			t.Fatal(err)
		}
		if _, err := r.SpawnedRunID(a, "spawned:x"); err != nil {
			t.Fatal(err)
		}
	}
	use()
	if !asked() {
		t.Error("new sessions and runs ask for no write")
	}
	use()
	if asked() {
		t.Error("known sessions and runs ask for a write")
	}
	if _, err := r.RunID(mustV7(t), RootRun); !errors.Is(err, ErrUnknownSession) || asked() {
		t.Errorf("a run of an unknown session: %v, or it asks for a write", err)
	}
	if _, err := r.RunID(mustResolve(t, r, pidReq(7)).TraceSessionID, RootRun); err != nil || asked() {
		t.Errorf("a process ID session, which is never saved, asks for a write (%v)", err)
	}
	if r.AdoptSDKSession(mustV7(t), mustV7(t)) || asked() {
		t.Error("an answer about an unknown session asks for a write")
	}
	if !r.AdoptSession(a, mustV7(t)) || !asked() {
		t.Error("an answer asks for no write")
	}
}

func TestTokenThatMovesAsksForAWrite(t *testing.T) {
	r := New()
	mustResolve(t, r, harnessReq("a"))
	mustResolve(t, r, sdkReq)
	asked := wakes(r)
	mustResolve(t, r, reqA)
	if !asked() {
		t.Error("the token is harness session A's now, but that is not saved")
	}
}

// A process ID session is not saved. Its token must not end up on another one.
func TestTokenOfAProcessIDSessionIsNotSaved(t *testing.T) {
	dir, c := t.TempDir(), newClock()
	r := mustOpen(t, dir, c)
	mustResolve(t, r, harnessReq("other"))
	mustResolve(t, r, reqPID)
	mustClose(t, r)
	if got, ok := inFile(t, dir, c, sdkReq); ok {
		t.Errorf("after a restart the token names %+v", got)
	}
}

func TestOpenWritesOnlyWhenItDroppedSomething(t *testing.T) {
	for name, tc := range map[string]struct {
		age  time.Duration
		want bool
	}{"nothing dropped": {time.Hour, false}, "one entry expired": {31 * day, true}} {
		t.Run(name, func(t *testing.T) {
			dir, c := t.TempDir(), newClock()
			writeSessions(t, dir, 1, func(int) time.Time { return c.now().Add(-tc.age) })
			wrote := make(chan struct{}, 9)
			r := openWithWriter(t, dir, func(string, []byte) error { wrote <- struct{}{}; return nil })
			defer func() { _ = r.Close() }()
			wait := 60 * time.Millisecond
			if tc.want {
				wait = 5 * time.Second
			}
			got := false
			select {
			case <-wrote:
				got = true
			case <-time.After(wait):
			}
			if got != tc.want {
				t.Errorf("Open wrote the file: %v, want %v", got, tc.want)
			}
		})
	}
}
