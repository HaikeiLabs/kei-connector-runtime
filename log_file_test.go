package connectorruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestMainForLogFile is not a test: it is the process the tests below start.
func TestMainForLogFile(t *testing.T) {
	args := os.Getenv("LOG_FILE_TEST_ARGS")
	if args == "" {
		t.Skip("helper process")
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	switch args {
	case "all-kinds":
		done := useLogFile()
		slog.Info("structured")
		fmt.Fprintln(os.Stderr, "plain")
		log.Print("standard")
		done()
		fmt.Fprintln(os.Stderr, "after")
		slog.Info("after-structured")
		os.Exit(0)
	case "crash":
		useLogFile()
		panic("crashed here")
	}
	os.Exit(Main("test", strings.Fields(args)))
}

// startLogFile runs the helper and returns its stderr and exit code. No
// control plane listens on the address it gets.
func startLogFile(t *testing.T, args, logFile string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainForLogFile$")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "LOG_FILE_TEST_ARGS=" + args,
		"KEI_RUNTIME_STATE_DIR=" + t.TempDir(), "KEI_RUNTIME_CONTROL_PLANE_URL=http://127.0.0.1:1", "KEI_RUNTIME_TOKEN=kh_live_test",
		// No one can create a socket below a file, not even root, so serve ends.
		"KEI_RUNTIME_SOCKET_PATH=/dev/null/runtime.sock"}
	if logFile != "" {
		cmd.Env = append(cmd.Env, "KEI_LOG_FILE="+logFile)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		t.Fatalf("%q did not end; stderr %q", args, &stderr)
	}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return stderr.String(), cmd.ProcessState.ExitCode()
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%v", err)
	}
	return string(raw)
}

// TestLogFileTakesEveryKindOfMessage: structured, plain and standard-library
// messages all go to the file, and none is lost when the command ends.
func TestLogFileTakesEveryKindOfMessage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	stderr, _ := startLogFile(t, "all-kinds", path)
	got := readLog(t, path)
	for _, want := range []string{`"msg":"structured"`, "plain\n", "standard"} {
		if !strings.Contains(got, want) {
			t.Errorf("file lacks %q:\n%s", want, got)
		}
	}
	if !strings.HasPrefix(stderr, "after\n") || !strings.Contains(stderr, "after-structured") || strings.Count(stderr, "\n") != 2 {
		t.Errorf("stderr = %q, want only what came after the end", stderr)
	}
}

func TestLogFileLeavesACrashOnStderr(t *testing.T) {
	stderr, code := startLogFile(t, "crash", filepath.Join(t.TempDir(), "kei.log"))
	if !strings.Contains(stderr, "crashed here") || code == 0 {
		t.Errorf("exit %d, stderr %q", code, stderr)
	}
}

// TestLogFileCommands: the long-running commands use the file, the others
// never do, and without the setting stderr is what it always was.
func TestLogFileCommands(t *testing.T) {
	for args, uses := range map[string]bool{
		"runtime heartbeat --timeout 1s": true,
		"serve":                          true,
		"collector --poll --jsonl /dev/null/x --control-plane-url ://bad": true,
		"runtime bootstrap --timeout 1s":                                  false,
		"collector --jsonl /dev/null/x --control-plane-url ://bad":        false,
		"policy sync":     false,
		"no-such-command": false,
	} {
		t.Run(args, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "kei.log")
			plain, code := startLogFile(t, args, "")
			if plain == "" || code == 0 {
				t.Fatalf("exit %d, stderr %q; the test needs a command that fails with a message", code, plain)
			}
			stderr, gotCode := startLogFile(t, args, path)
			if gotCode != code {
				t.Errorf("exit %d with the setting, %d without", gotCode, code)
			}
			if !uses {
				if _, err := os.Stat(path); err == nil || stderr == "" {
					t.Errorf("used the file; stderr %q", stderr)
				}
				return
			}
			if stderr != "" || readLog(t, path) == "" {
				t.Errorf("stderr %q, file %q", stderr, readLog(t, path))
			}
		})
	}
}

// TestLogFileThatCannotBeUsed: the command runs as before, on stderr, with
// one line that says why.
func TestLogFileThatCannotBeUsed(t *testing.T) {
	const args = "runtime heartbeat --timeout 1s"
	plain, code := startLogFile(t, args, "")
	stderr, gotCode := startLogFile(t, args, "kei.log")
	if gotCode != code || strings.Count(stderr, "kei_log_file_unavailable") != 1 || strings.Count(stderr, "\n") != strings.Count(plain, "\n")+1 {
		t.Errorf("exit %d (want %d), stderr:\n%s\nwithout the setting:\n%s", gotCode, code, stderr, plain)
	}
}
