// Package logfile writes a process's log to its own file and keeps that file
// small.
package logfile

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// MaxBytes is the size a log file may reach. With the two older files beside
// it, one process keeps at most three times that.
const MaxBytes = 5 << 20

// retryAfter is how long a Writer stays on its fallback before it tries the
// file again, and how often it checks that its file is still in place.
const retryAfter = time.Minute

// Writer appends to <path>. When a write would take the file past its limit,
// <path>.1 becomes <path>.2, the file becomes <path>.1 and a new one starts.
// When the file cannot be written, the write goes to the fallback instead, so
// Write never fails.
type Writer struct {
	path     string
	limit    int64
	fallback io.Writer
	now      func() time.Time
	writeTo  func(*os.File, []byte) (int, error)

	mu      sync.Mutex
	lock    *os.File // held until Close or exit: one process per file
	f       *os.File // nil while the file cannot be used
	size    int64
	checked time.Time // when f was last opened, found in place, or given up
	warned  bool      // one warning until a write to the file works again
}

// Open returns a Writer for the file at path, an absolute path. It fails if
// path has the name of an older file or a lock, which may belong to another log,
// the file cannot be opened, if another process writes to it, or if fallback
// or standard output already goes there.
func Open(path string, fallback io.Writer) (*Writer, error) {
	return open(path, fallback, MaxBytes)
}

func open(path string, fallback io.Writer, limit int64) (*Writer, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%q is not an absolute path", path)
	}
	for _, suffix := range []string{".1", ".2", ".lock"} {
		if strings.HasSuffix(path, suffix) {
			return nil, fmt.Errorf("%s ends in %s, which is kept for the files beside a log", path, suffix)
		}
	}
	switch info, err := os.Lstat(path); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return nil, err
	case !info.Mode().IsRegular():
		// Behind a link, two paths could name one file and get two locks.
		return nil, fmt.Errorf("%s is not a regular file", path)
	case goesTo(fallback, info), goesTo(os.Stdout, info):
		return nil, fmt.Errorf("%s already receives this process's output", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another process writes to %s", path)
		}
		return nil, fmt.Errorf("lock %s: %w", lock.Name(), err)
	}
	w := &Writer{path: path, limit: limit, fallback: fallback, now: time.Now, writeTo: (*os.File).Write, lock: lock}
	if err := w.openFile(); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return w, nil
}

// goesTo reports whether out is the file that info describes.
func goesTo(out io.Writer, info fs.FileInfo) bool {
	f, ok := out.(*os.File)
	if !ok {
		return false
	}
	got, err := f.Stat()
	return err == nil && os.SameFile(got, info)
}

// Write writes p, one or more whole lines, to the file or to the fallback.
func (w *Writer) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.writeFile(p); err != nil {
		if w.f != nil {
			_ = w.f.Close()
			w.f, w.checked = nil, w.now()
		}
		if !w.warned {
			w.warned = true
			_, _ = fmt.Fprintf(w.fallback, "{\"level\":\"WARN\",\"msg\":\"kei_log_file_unavailable\",\"path\":%q,\"error\":%q}\n", w.path, err)
		}
		_, _ = w.fallback.Write(p)
		return len(p), nil
	}
	if w.lock != nil {
		w.warned = false
	}
	return len(p), nil
}

var errWaiting = errors.New("the file could not be written a moment ago")

func (w *Writer) writeFile(p []byte) error {
	if w.lock == nil { // closed
		_, _ = w.fallback.Write(p)
		return nil
	}
	if w.now().Sub(w.checked) >= retryAfter {
		if err := w.recheck(); err != nil {
			return err
		}
	}
	if w.f == nil {
		return errWaiting
	}
	if w.size > 0 && w.size+int64(len(p)) > w.limit {
		if err := w.rotate(); err != nil {
			return err
		}
	}
	n, err := w.writeTo(w.f, p)
	if err != nil {
		if n > 0 {
			// The whole write goes to the fallback; keep no half line here.
			_ = w.f.Truncate(w.size)
		}
		return err
	}
	w.size += int64(n)
	return nil
}

// recheck opens the file again if it was given up, or if it is no longer the
// one at path because someone deleted or renamed it.
func (w *Writer) recheck() error {
	w.checked = w.now()
	if w.f != nil {
		have, err := w.f.Stat()
		if err != nil {
			return err
		}
		if at, err := os.Lstat(w.path); err == nil && os.SameFile(have, at) {
			return nil
		}
		_ = w.f.Close()
		w.f = nil
	}
	return w.openFile()
}

func (w *Writer) rotate() error {
	for _, r := range [][2]string{{w.path + ".1", w.path + ".2"}, {w.path, w.path + ".1"}} {
		if err := os.Rename(r[0], r[1]); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	_ = w.f.Close()
	w.f = nil
	return w.openFile()
}

func (w *Writer) openFile() error {
	w.checked = w.now()
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err == nil && info.Mode().Perm() != 0o600 {
		err = f.Chmod(0o600)
	}
	if err != nil {
		_ = f.Close()
		return err
	}
	w.f, w.size = f, info.Size()
	return nil
}

// Close gives the file up for another process. Later writes go to the
// fallback.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil {
		return nil
	}
	var err error
	if w.f != nil {
		err = w.f.Close()
		w.f = nil
	}
	err = errors.Join(err, w.lock.Close())
	w.lock = nil
	return err
}
