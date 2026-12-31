package connectorruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	if os.Getenv("KEI_RUN_HELPER") == "1" {
		os.Exit(runHelperChild())
	}
	dir, err := os.MkdirTemp("", "kei-connector-runtime-test-state-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("KEI_RUNTIME_STATE_DIR", filepath.Join(dir, "policy-state"))
	// The tests replace HOME (so no test ever reads the real ~/.config/kei.yaml);
	// pin git's and go's settings first, or go builds inside the tests lose the
	// global gitconfig (safe.directory) and the module and build caches.
	if os.Getenv("GIT_CONFIG_GLOBAL") == "" {
		if origHome, err := os.UserHomeDir(); err == nil {
			gitconfig := filepath.Join(origHome, ".gitconfig")
			if _, err := os.Stat(gitconfig); err == nil {
				_ = os.Setenv("GIT_CONFIG_GLOBAL", gitconfig)
			}
		}
	}
	if out, err := exec.Command("go", "env", "GOPATH", "GOMODCACHE", "GOCACHE").Output(); err == nil {
		if lines := strings.Split(strings.TrimSpace(string(out)), "\n"); len(lines) == 3 {
			for i, key := range []string{"GOPATH", "GOMODCACHE", "GOCACHE"} {
				if os.Getenv(key) == "" {
					_ = os.Setenv(key, strings.TrimSpace(lines[i]))
				}
			}
		}
	}
	// No test ever reads the real ~/.config/kei.yaml.
	home, err := os.MkdirTemp("", "kei-connector-runtime-test-home-")
	if err != nil {
		panic(err)
	}
	_ = os.Setenv("HOME", home)
	// Never run the real `kei harness sync` from a test.
	_ = os.Setenv("KEI_PROXY_HARNESS_RESYNC_INTERVAL", "off")
	code := m.Run()
	_ = os.RemoveAll(dir)
	_ = os.RemoveAll(home)
	os.Exit(code)
}

// runHelperChild is the child `kei-proxy run` spawns in the commands:run
// tests (the test binary re-executed with KEI_RUN_HELPER=1). It reports the
// SHA-256 of $GH_TOKEN and its environment's keys, echoes the raw token on
// both streams (which the daemon must redact), and exits with
// $KEI_RUN_HELPER_EXIT.
func runHelperChild() int {
	token := os.Getenv("GH_TOKEN")
	sum := sha256.Sum256([]byte(token))
	var keys []string
	for _, entry := range os.Environ() {
		key, _, _ := strings.Cut(entry, "=")
		keys = append(keys, key)
	}
	sort.Strings(keys)
	fmt.Printf("token-sha256=%s\n", hex.EncodeToString(sum[:]))
	fmt.Printf("raw=%s\n", token)
	fmt.Printf("env-keys=%s\n", strings.Join(keys, ","))
	fmt.Fprintf(os.Stderr, "err-raw=%s\n", token)

	code, _ := strconv.Atoi(os.Getenv("KEI_RUN_HELPER_EXIT"))
	return code
}
