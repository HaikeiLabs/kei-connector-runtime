package connectorruntime

import (
	"bufio"
	"io"
	"log/slog"
	"os"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/logfile"
)

// logFileEnv names the file a long-running command logs to. Unset, it logs to
// stderr.
const logFileEnv = "KEI_LOG_FILE"

// useLogFile sends what this process logs to the file KEI_LOG_FILE names,
// instead of stderr, which the command got as its stderr. It returns where the
// command writes from now on. Call it before the command starts anything that
// logs, and done when the command ends. Call it only once the arguments and
// settings are good: what is wrong with them belongs where the user looks. A
// file that cannot be used is reported on stderr, and the command logs there as
// if the setting were absent.
func useLogFile(stderr io.Writer) (out io.Writer, done func()) {
	path := os.Getenv(logFileEnv)
	if path == "" {
		return stderr, func() {}
	}
	file, err := logfile.Open(path, os.Stderr)
	if err == nil {
		if done, err = moveLogs(file, logStuckAfter); err == nil {
			return os.Stderr, done
		}
		_ = file.Close()
	}
	slog.Warn("kei_log_file_unavailable", "path", path, "error", err, "hint", "this process logs to stderr")
	return stderr, func() {}
}

// logStuckAfter is how long the end of a command waits for one line to reach
// the file. It waits longer as long as lines still move.
const logStuckAfter = 5 * time.Second

// stderrLogger logs to the real stderr while the log goes to a file. It is nil
// otherwise.
var stderrLogger *slog.Logger

// logFatal logs the error that ends the command. If the log goes to a file, the
// error is also on stderr, for whoever started the command by hand.
func logFatal(msg string, args ...any) {
	if stderrLogger != nil {
		stderrLogger.Error(msg, args...)
	}
	slog.Error(msg, args...)
}

// moveLogs sends this process's log to file until done is called.
//
// Structured messages go straight to the file. Plain messages are written to
// os.Stderr all over the program, so that becomes a pipe to the same file. The
// Go runtime writes a crash to the real stderr, past the pipe.
func moveLogs(file io.WriteCloser, stuckAfter time.Duration) (done func(), err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	copied, moved := make(chan struct{}), make(chan struct{}, 1)
	go func() {
		defer close(copied)
		// Here and not in done, which must not wait for a disk that hangs.
		defer func() { _ = file.Close() }()
		lines := bufio.NewReader(r)
		for {
			line, err := lines.ReadBytes('\n')
			if len(line) > 0 {
				_, _ = file.Write(line)
				select {
				case moved <- struct{}{}:
				default:
				}
			}
			if err != nil {
				return
			}
		}
	}()
	stderr, logger := os.Stderr, slog.Default()
	os.Stderr, stderrLogger = w, logger
	slog.SetDefault(slog.New(slog.NewJSONHandler(file, nil)))
	return func() {
		slog.SetDefault(logger)
		os.Stderr, stderrLogger = stderr, nil
		_ = w.Close()
		for {
			select {
			case <-copied:
				return
			case <-moved:
			case <-time.After(stuckAfter):
				slog.Warn("kei_log_file_incomplete", "hint", "the log file did not take the last lines before this process ended")
				return
			}
		}
	}, nil
}
