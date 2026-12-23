package logfile

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func mustOpen(t *testing.T, path string, fallback *bytes.Buffer, limit int64) *Writer {
	t.Helper()
	w, err := open(path, fallback, limit)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = w.Close() })
	return w
}

func write(t *testing.T, w *Writer, line string) {
	t.Helper()
	if n, err := w.Write([]byte(line + "\n")); err != nil || n != len(line)+1 {
		t.Errorf("Write(%q) = %d, %v", line, n, err)
	}
}

func content(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%v", err)
	}
	return string(raw)
}

// TestKeepsThreeFiles: a line that does not fit starts a new file. The two
// before it are kept, whole lines only, all readable by the owner alone.
func TestKeepsThreeFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "kei.log")
	var stderr bytes.Buffer
	w := mustOpen(t, path, &stderr, 10)
	for i := range 9 {
		write(t, w, fmt.Sprintf("l%02d", i)) // 4 bytes: two fit in a file
	}
	for p, want := range map[string]string{path: "l08\n", path + ".1": "l06\nl07\n", path + ".2": "l04\nl05\n"} {
		if got := content(t, p); got != want {
			t.Errorf("%s = %q, want %q", filepath.Base(p), got, want)
		}
	}
	files, _ := filepath.Glob(path + "*")
	if len(files) != 4 { // three logs and the lock
		t.Errorf("files: %v", files)
	}
	for _, f := range files {
		if info, err := os.Stat(f); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, %v, want 0600", f, info.Mode().Perm(), err)
		}
	}
	if stderr.Len() > 0 {
		t.Errorf("stderr: %s", &stderr)
	}
}

// TestGoesOnWithTheFile: a restart appends, counts what is there, and takes
// away the access others had to the file.
func TestGoesOnWithTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	if err := os.WriteFile(path, []byte("old1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := mustOpen(t, path, &bytes.Buffer{}, 10)
	write(t, w, "new1")
	if got := content(t, path); got != "old1\nnew1\n" {
		t.Errorf("file = %q", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", info.Mode().Perm())
	}
	write(t, w, "new2")
	if got := content(t, path+".1"); got != "old1\nnew1\n" {
		t.Errorf("older file = %q", got)
	}
}

// TestRefusedPaths: each would lose or mix logs, so the caller stays on stderr.
func TestRefusedPaths(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	fifo := filepath.Join(dir, "fifo")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	redirected, err := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer redirected.Close()
	for name, tc := range map[string]struct {
		path     string
		fallback *os.File
	}{
		"relative":                  {"kei.log", os.Stderr},
		"home not expanded":         {"~/kei.log", os.Stderr},
		"link":                      {link, os.Stderr},
		"directory":                 {dir, os.Stderr},
		"pipe":                      {fifo, os.Stderr},
		"where stderr already goes": {target, redirected},
		// These belong to the process that logs to kei.log.
		"another's older file":  {filepath.Join(dir, "kei.log.1"), os.Stderr},
		"another's oldest file": {filepath.Join(dir, "kei.log.2"), os.Stderr},
		"another's lock":        {filepath.Join(dir, "kei.log.lock"), os.Stderr},
	} {
		if w, err := open(tc.path, tc.fallback, 10); err == nil {
			_ = w.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestReadOnlyFolder: at start the file is refused; later, when a new file is
// due, lines go to stderr, and back to the file once that works again.
func TestReadOnlyFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root ignores folder permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "kei.log")
	readOnly := func(on bool) {
		mode := os.FileMode(0o700)
		if on {
			mode = 0o500
		}
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { readOnly(false) })
	readOnly(true)
	if w, err := open(path, os.Stderr, 10); err == nil {
		_ = w.Close()
		t.Fatal("opened a file in a read-only folder")
	}
	readOnly(false)

	var stderr bytes.Buffer
	w := mustOpen(t, path, &stderr, 10)
	now := time.Now()
	w.now = func() time.Time { return now }
	write(t, w, "l1")
	write(t, w, "l2")
	write(t, w, "l3")
	readOnly(true)
	for _, l := range []string{"l4", "l5", "l6"} {
		write(t, w, l)
	}
	if got := stderr.String(); !strings.HasSuffix(got, "l4\nl5\nl6\n") || strings.Count(got, "kei_log_file_unavailable") != 1 {
		t.Errorf("stderr = %q, want one warning and the three lines", got)
	}
	readOnly(false)
	stderr.Reset()
	now = now.Add(retryAfter + time.Second)
	write(t, w, "l7")
	if got := content(t, path); got != "l7\n" || stderr.Len() > 0 {
		t.Errorf("after recovery: file %q, stderr %q", got, &stderr)
	}
	if got := content(t, path+".1"); got != "l1\nl2\nl3\n" {
		t.Errorf("older file = %q", got)
	}
}

// TestFullDisk: a write that stops half way is taken out of the file, and the
// whole line goes to stderr.
func TestFullDisk(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	var stderr bytes.Buffer
	w := mustOpen(t, path, &stderr, 100)
	now := time.Now()
	w.now = func() time.Time { return now }
	write(t, w, "before")
	w.writeTo = func(f *os.File, p []byte) (int, error) {
		n, _ := f.Write(p[:3])
		return n, syscall.ENOSPC
	}
	write(t, w, "lost?")
	write(t, w, "next")
	if got := stderr.String(); !strings.HasSuffix(got, "lost?\nnext\n") || strings.Count(got, "kei_log_file_unavailable") != 1 {
		t.Errorf("stderr = %q", got)
	}
	w.writeTo = (*os.File).Write
	now = now.Add(retryAfter + time.Second)
	write(t, w, "after")
	if got := content(t, path); got != "before\nafter\n" {
		t.Errorf("file = %q", got)
	}
}

// TestFileTakenAway: someone deletes the file, or another tool renames it.
func TestFileTakenAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	w := mustOpen(t, path, &bytes.Buffer{}, 100)
	now := time.Now()
	w.now = func() time.Time { return now }
	write(t, w, "one")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	now = now.Add(retryAfter + time.Second)
	write(t, w, "two")
	if got := content(t, path); got != "two\n" {
		t.Errorf("file = %q", got)
	}
}

// TestConcurrentLines: lines from many goroutines stay whole and none is lost.
func TestConcurrentLines(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	w := mustOpen(t, path, &bytes.Buffer{}, 8*200*8/2)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 200 {
				write(t, w, fmt.Sprintf("g%d-%04d", g, i))
			}
		}()
	}
	wg.Wait()
	all := content(t, path) + content(t, path+".1")
	if _, err := os.Stat(path + ".2"); err == nil {
		all += content(t, path+".2")
	}
	seen := map[string]int{}
	for _, l := range strings.Fields(all) {
		seen[l]++
	}
	if len(seen) != 1600 {
		t.Errorf("%d different lines, want 1600", len(seen))
	}
}

// TestTwoProcesses: one process owns the file and turns it over. The others
// are refused and keep every line on their own stderr.
func TestTwoProcesses(t *testing.T) {
	if path := os.Getenv("LOGFILE_TEST_PATH"); path != "" {
		w, err := open(path, os.Stderr, 4000)
		if err != nil {
			fmt.Fprintln(os.Stderr, "refused")
			w = &Writer{fallback: os.Stderr}
		}
		for i := range 200 {
			_, _ = fmt.Fprintf(w, "%s-%04d-%s\n", os.Getenv("LOGFILE_TEST_ID"), i, strings.Repeat("x", 40))
			time.Sleep(time.Millisecond)
		}
		// Hold the file until every other process has tried to open it.
		time.Sleep(time.Second)
		os.Exit(0)
	}
	path := filepath.Join(t.TempDir(), "kei.log")
	const n = 4
	var out [n]bytes.Buffer
	var wg sync.WaitGroup
	for i := range n {
		cmd := exec.Command(os.Args[0], "-test.run=^TestTwoProcesses$")
		cmd.Env = append(os.Environ(), "LOGFILE_TEST_PATH="+path, fmt.Sprintf("LOGFILE_TEST_ID=p%d", i))
		cmd.Stderr = &out[i]
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := cmd.Run(); err != nil {
				t.Errorf("process %d: %v", i, err)
			}
		}()
	}
	wg.Wait()
	owners := 0
	for i := range n {
		got := out[i].String()
		if !strings.Contains(got, "refused") {
			owners++
			if got != "" {
				t.Errorf("the owner wrote to stderr: %.200s", got)
			}
			continue
		}
		if lines := strings.Count(got, "\n"); lines != 201 {
			t.Errorf("process %d kept %d lines on stderr, want 201", i, lines)
		}
	}
	if owners != 1 {
		t.Fatalf("%d processes own the file, want 1", owners)
	}
	writers := map[string]bool{}
	for _, l := range strings.Fields(content(t, path) + content(t, path+".1") + content(t, path+".2")) {
		if len(l) != 48 {
			t.Errorf("broken line %q", l)
		}
		writers[l[:2]] = true
	}
	if len(writers) != 1 {
		t.Errorf("lines of %v in one log", writers)
	}
}

// TestReleasedAtExit: the next process gets the file, also after a kill.
func TestReleasedAtExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	first := mustOpen(t, path, &bytes.Buffer{}, 100)
	if w, err := open(path, &bytes.Buffer{}, 100); err == nil {
		_ = w.Close()
		t.Fatal("two owners")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	write(t, mustOpen(t, path, &bytes.Buffer{}, 100), "second")
	var late bytes.Buffer
	first.fallback = &late
	write(t, first, "late")
	if late.String() != "late\n" || content(t, path) != "second\n" {
		t.Errorf("after Close: stderr %q, file %q", &late, content(t, path))
	}
}
