package connectorruntime

import (
	"bufio"
	"log/slog"
	"os"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/logfile"
)

// logFileEnv names the file a long-running command logs to. Unset, it logs to
// stderr.
const logFileEnv = "KEI_LOG_FILE"

// useLogFile sends what this process logs to the file KEI_LOG_FILE names,
// instead of stderr. Call it before the command starts any goroutine, and done
// when the command ends. A file that cannot be used is reported on stderr, and
// the command logs there as if the setting were absent.
//
// Structured messages go straight to the file. Plain messages are written to
// os.Stderr all over the program, so that becomes a pipe to the same file. The
// Go runtime writes a crash to the real stderr, past the pipe.
func useLogFile() (done func()) {
	path := os.Getenv(logFileEnv)
	if path == "" {
		return func() {}
	}
	stderr, logger := os.Stderr, slog.Default()
	file, err := logfile.Open(path, stderr)
	if err != nil {
		slog.Warn("kei_log_file_unavailable", "path", path, "error", err, "hint", "this process logs to stderr")
		return func() {}
	}
	r, w, err := os.Pipe()
	if err != nil {
		_ = file.Close()
		slog.Warn("kei_log_file_unavailable", "path", path, "error", err, "hint", "this process logs to stderr")
		return func() {}
	}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		lines := bufio.NewReader(r)
		for {
			line, err := lines.ReadBytes('\n')
			if len(line) > 0 {
				_, _ = file.Write(line)
			}
			if err != nil {
				return
			}
		}
	}()
	os.Stderr = w
	slog.SetDefault(slog.New(slog.NewJSONHandler(file, nil)))
	return func() {
		slog.SetDefault(logger)
		os.Stderr = stderr
		_ = w.Close()
		select {
		case <-copied:
		case <-time.After(time.Second): // a child process still holds the pipe
		}
		_ = file.Close()
	}
}
