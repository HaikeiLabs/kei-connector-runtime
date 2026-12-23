package connectorruntime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// TestMainForLogFile is not a test: it is the process the tests below start.
func TestMainForLogFile(t *testing.T) {
	args := os.Getenv("LOG_FILE_TEST_ARGS")
	if args == "" {
		t.Skip("helper process")
	}
	// TestMain made a state directory of its own. Exit below skips its cleanup.
	_ = os.RemoveAll(filepath.Dir(os.Getenv("KEI_RUNTIME_STATE_DIR")))
	_ = os.Setenv("KEI_RUNTIME_STATE_DIR", os.Getenv("LOG_FILE_TEST_STATE_DIR"))
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	switch args {
	case "all-kinds":
		_, done := useLogFile(os.Stderr)
		slog.Info("structured")
		fmt.Fprintln(os.Stderr, "plain")
		log.Print("standard")
		done()
		fmt.Fprintln(os.Stderr, "after")
		slog.Info("after-structured")
		os.Exit(0)
	case "crash":
		useLogFile(os.Stderr)
		panic("crashed here")
	}
	if os.Getenv("LOG_FILE_TEST_STOP") != "" { // stop it once it has logged
		go func() {
			for {
				if info, err := os.Stat(os.Getenv("KEI_LOG_FILE")); err == nil && info.Size() > 0 {
					_ = syscall.Kill(os.Getpid(), syscall.SIGTERM)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
	}
	os.Exit(Main("test", strings.Fields(args)))
}

// startLogFile runs the helper and returns its stderr and exit code. No
// control plane listens on the address it gets.
func startLogFile(t *testing.T, args, logFile string, env ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMainForLogFile$")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "LOG_FILE_TEST_ARGS=" + args,
		"LOG_FILE_TEST_STATE_DIR=" + t.TempDir(), "KEI_RUNTIME_CONTROL_PLANE_URL=http://127.0.0.1:1", "KEI_RUNTIME_TOKEN=kh_live_test_token_not_real_0000",
		// No one can create a socket below a file, not even root, so serve ends.
		"KEI_RUNTIME_SOCKET_PATH=/dev/null/runtime.sock"}
	if logFile != "" {
		cmd.Env = append(cmd.Env, "KEI_LOG_FILE="+logFile)
	}
	cmd.Env = append(cmd.Env, env...)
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
		"runtime heartbeat --timeout 1s":                           true,
		"runtime bootstrap --timeout 1s":                           false,
		"collector --jsonl /dev/null/x --control-plane-url ://bad": false,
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

// TestLogFileServeEndsWithAnError: serve finds out late that a setting is
// unusable. Whoever started it by hand reads why where they look, once, and the
// file has it too.
func TestLogFileServeEndsWithAnError(t *testing.T) {
	refuses := httptest.NewServer(http.NotFoundHandler())
	defer refuses.Close()
	dir, err := os.MkdirTemp("", "k") // a socket path must be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	owned := t.TempDir()
	release, err := keiruntime.ClaimStateDir(owned)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	socket := "KEI_RUNTIME_SOCKET_PATH=" + filepath.Join(dir, "s")
	for _, tc := range []struct {
		want string
		env  []string
	}{
		{"runtime_unix_listener_failed", nil},
		{"runtime_state_dir_unavailable", []string{"LOG_FILE_TEST_STATE_DIR=" + owned}},
		{"runtime_http_listener_failed", []string{socket, "KEI_PROXY_LISTEN_ADDR=nonsense"}},
		{"runtime_serve_stopped", []string{socket, "KEI_PROXY_LISTEN_ADDR=127.0.0.1:0", "KEI_RUNTIME_CONTROL_PLANE_URL=" + refuses.URL}},
	} {
		t.Run(tc.want, func(t *testing.T) {
			want := `"msg":"` + tc.want + `"`
			path := filepath.Join(t.TempDir(), "kei.log")
			plain, code := startLogFile(t, "serve", "", tc.env...)
			if code == 0 || strings.Count(plain, want) != 1 {
				t.Fatalf("without the setting: exit %d, stderr %q", code, plain)
			}
			stderr, gotCode := startLogFile(t, "serve", path, tc.env...)
			if gotCode != code || strings.Count(stderr, "\n") != 1 || !strings.Contains(stderr, want) {
				t.Errorf("exit %d (want %d), stderr %q, want only the error", gotCode, code, stderr)
			}
			if got := readLog(t, path); strings.Count(got, want) != 1 {
				t.Errorf("file %q", got)
			}
		})
	}
}

func TestLogFileCollectorPoll(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kei.log")
	stderr, code := startLogFile(t, "collector --poll", path, "LOG_FILE_TEST_STOP=1")
	if stderr != "" || code != 0 || !strings.Contains(readLog(t, path), "audit collector") {
		t.Errorf("exit %d, stderr %q, file %q", code, stderr, readLog(t, path))
	}
}

// TestLogFileStartupErrorsStayOnStderr: whoever types a command wrongly, asks
// for help or forgets a setting reads the answer where they look, and no log
// file is made for it.
func TestLogFileStartupErrorsStayOnStderr(t *testing.T) {
	const noToken, badURL = "KEI_RUNTIME_TOKEN=", "KEI_RUNTIME_CONTROL_PLANE_URL=://bad"
	for _, tc := range []struct{ args, env, want string }{
		{"runtime heartbeat --help", "", "Usage of runtime heartbeat"},
		{"runtime heartbeat --nope", "", "flag provided but not defined"},
		{"runtime heartbeat --interval 300ms", "", "--interval must be at least"},
		{"runtime heartbeat --output xml", "", "--output must be"},
		{"runtime heartbeat stray", "", "no positional arguments"},
		{"runtime heartbeat", noToken, "KEI_RUNTIME_TOKEN is required"},
		{"runtime heartbeat", badURL, "KEI_RUNTIME_CONTROL_PLANE_URL is invalid"},
		{"runtime heartbeat --output jsonl", noToken, "KEI_RUNTIME_TOKEN is required"},
		{"runtime heartbeat --output jsonl", "KEI_HEARTBEAT_RUN_ID=not an id", "runtime heartbeat failed"},
		{"collector --poll --nope", "", "flag provided but not defined"},
		{"collector --poll -h --batch-size 1", "", "kei-proxy collector"},
		{"collector --poll", noToken, "KEI_RUNTIME_TOKEN is required"},
		{"collector --poll", badURL, "KEI_RUNTIME_CONTROL_PLANE_URL is invalid"},
		{"serve stray", "", "does not accept positional arguments"},
		{"serve", "KEI_CREDENTIAL_RELEASE=nonsense", "KEI_CREDENTIAL_RELEASE must be"},
	} {
		t.Run(tc.args+" "+tc.env, func(t *testing.T) {
			var env []string
			if tc.env != "" {
				env = append(env, tc.env)
			}
			path := filepath.Join(t.TempDir(), "kei.log")
			plain, code := startLogFile(t, tc.args, "", env...)
			stderr, gotCode := startLogFile(t, tc.args, path, env...)
			if !strings.Contains(plain, tc.want) || !strings.Contains(stderr, tc.want) || gotCode != code {
				t.Errorf("exit %d, stderr %q\nwithout the setting: exit %d, stderr %q", gotCode, stderr, code, plain)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("made a log file: %q", readLog(t, path))
			}
		})
	}
}

// slowFile is a log file on a slow disk, or on one that hangs.
type slowFile struct {
	mu    sync.Mutex
	lines int
	delay time.Duration
	hang  chan struct{} // if set, every use waits for it
}

func (f *slowFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.hang != nil {
		<-f.hang
	}
	time.Sleep(f.delay)
	f.lines++
	return len(p), nil
}

func (f *slowFile) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	return nil
}

// TestLogFileSlowDiskAtExit: the end waits for as long as lines still move,
// however long that takes in all.
func TestLogFileSlowDiskAtExit(t *testing.T) {
	const lines = 400
	file := &slowFile{delay: 5 * time.Millisecond}
	done, err := moveLogs(file, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	for range lines {
		fmt.Fprintln(os.Stderr, "line")
	}
	done()
	file.mu.Lock()
	defer file.mu.Unlock()
	if file.lines != lines {
		t.Errorf("%d lines in the file, want %d", file.lines, lines)
	}
}

// TestLogFileHangingDiskAtExit: a write that never returns does not keep the
// process, and stderr says that lines are missing.
func TestLogFileHangingDiskAtExit(t *testing.T) {
	var stderr bytes.Buffer
	logger := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&stderr, nil)))
	defer slog.SetDefault(logger)
	file := &slowFile{hang: make(chan struct{})}
	defer close(file.hang)
	done, err := moveLogs(file, 50*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(os.Stderr, "line")
	ended := make(chan struct{})
	go func() {
		done()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the process waits for the disk")
	}
	if strings.Count(stderr.String(), "kei_log_file_incomplete") != 1 {
		t.Errorf("stderr = %q", &stderr)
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
