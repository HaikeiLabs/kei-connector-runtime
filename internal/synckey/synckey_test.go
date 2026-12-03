package synckey

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func writeKeyFile(t *testing.T, content string, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "sync.key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func assertNoKey(t *testing.T, label, text string) {
	t.Helper()
	if strings.Contains(text, testKey) || strings.Contains(text, "envsecret") {
		t.Fatalf("%s leaks the key: %q", label, text)
	}
}

func TestResolveReadsOwnerOnlyFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o400, 0o600} {
		path := writeKeyFile(t, testKey+"\n", mode)
		var warn bytes.Buffer
		key, err := Resolve("", path, &warn)
		if err != nil {
			t.Fatalf("mode %04o: %v", mode, err)
		}
		if key != testKey {
			t.Fatalf("mode %04o: key not trimmed or wrong", mode)
		}
		if warn.Len() != 0 {
			t.Fatalf("mode %04o: unexpected warning %q", mode, warn.String())
		}
	}
}

func TestResolveRefusesGroupOrWorldReadableFile(t *testing.T) {
	for _, mode := range []os.FileMode{0o640, 0o644, 0o604, 0o440, 0o700} {
		path := writeKeyFile(t, testKey, mode)
		key, err := Resolve("", path, &bytes.Buffer{})
		if err == nil {
			t.Fatalf("mode %04o: accepted", mode)
		}
		if key != "" {
			t.Fatalf("mode %04o: returned a key with an error", mode)
		}
		msg := err.Error()
		assertNoKey(t, "error", msg)
		if !strings.Contains(msg, EnvFile) || !strings.Contains(msg, "0400 or 0600") {
			t.Fatalf("mode %04o: error does not explain the fix: %q", mode, msg)
		}
	}
}

func TestResolveRefusesMissingEmptyAndNonRegularFiles(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"missing":   filepath.Join(t.TempDir(), "absent.key"),
		"empty":     writeKeyFile(t, " \n", 0o400),
		"directory": dir,
	}
	for name, path := range cases {
		if _, err := Resolve("", path, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), EnvFile) {
			t.Fatalf("%s: err=%v", name, err)
		}
	}
}

func TestResolveFileWinsOverEnvAndWarns(t *testing.T) {
	path := writeKeyFile(t, testKey, 0o400)
	var warn bytes.Buffer
	key, err := Resolve("envsecret", path, &warn)
	if err != nil {
		t.Fatal(err)
	}
	if key != testKey {
		t.Fatal("file did not win over the environment variable")
	}
	assertNoKey(t, "warning", warn.String())
	if !strings.HasPrefix(warn.String(), "WARN ") || !strings.Contains(warn.String(), EnvKey) || !strings.Contains(warn.String(), "deprecated") {
		t.Fatalf("warning=%q", warn.String())
	}
}

func TestResolveEnvOnlyWarnsDeprecated(t *testing.T) {
	var warn bytes.Buffer
	key, err := Resolve("envsecret", "", &warn)
	if err != nil || key != "envsecret" {
		t.Fatalf("env-only resolve failed: err=%v", err)
	}
	assertNoKey(t, "warning", warn.String())
	if !strings.Contains(warn.String(), "deprecated") || !strings.Contains(warn.String(), EnvFile) {
		t.Fatalf("warning=%q", warn.String())
	}
}

func TestResolveFileErrorDoesNotFallBackToEnv(t *testing.T) {
	path := writeKeyFile(t, testKey, 0o644)
	if key, err := Resolve("envsecret", path, &bytes.Buffer{}); err == nil || key != "" {
		t.Fatalf("a bad file fell back to the environment: err=%v", err)
	}
}

func TestResolveNothingConfigured(t *testing.T) {
	var warn bytes.Buffer
	key, err := Resolve("", "", &warn)
	if err != nil || key != "" || warn.Len() != 0 {
		t.Fatalf("key=%q err=%v warn=%q", key, err, warn.String())
	}
}

func TestConfigured(t *testing.T) {
	if Configured("", "") || !Configured("k", "") || !Configured("", "/p") {
		t.Fatal("Configured is wrong")
	}
}
