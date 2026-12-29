package connectorruntime

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// The kei.yaml values the tests use. The token matches the runtime token
// format so loaded values pass serve's existing validation.
const (
	testFileURL   = "https://gw.file.example.com"
	testFileToken = "kh_live_12345678901234567890"
	testEnvToken  = "kh_live_09876543210987654321"
	testEnvURL    = "https://gw.env.example.com"
)

const testKeiYAML = "control_plane_url: \"" + testFileURL + "\"\nruntime_token: \"" + testFileToken + "\"\n"

// writeServeKeiYAML points HOME at a fresh temp directory, so no test ever
// reads the real ~/.config/kei.yaml, and when contents is not empty writes
// the file there with mode (0o600 when mode is 0). It returns the home.
func writeServeKeiYAML(t *testing.T, contents string, mode os.FileMode) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	if contents == "" {
		return home
	}
	dir := filepath.Join(home, ".config")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "kei.yaml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	if mode != 0 {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

// clearRuntimeEnv empties the runtime settings for the test, so a developer's
// shell cannot leak them into a case. Empty is equivalent to unset here.
func clearRuntimeEnv(t *testing.T) {
	t.Setenv("KEI_RUNTIME_TOKEN", "")
	t.Setenv("KEI_RUNTIME_CONTROL_PLANE_URL", "")
	t.Setenv("KEI_RUNTIME_TOKEN_SOURCE", "")
}

func TestApplyServeConfigFile(t *testing.T) {
	tokenOnly := "runtime_token: \"" + testFileToken + "\"\n"
	urlOnly := "control_plane_url: \"" + testFileURL + "\"\n"
	unknownKeys := "harness_url: \"https://harness.example.com\"\n" +
		"model_endpoint: \"http://127.0.0.1:11434\"\n" +
		"model: \"test-model\"\n" +
		"update_check: false\n" +
		"version_reporter_id: \"old\"\n" +
		"some_future_key: \"ignored\"\n"

	cases := []struct {
		name    string
		cfg     Config
		file    string
		mode    os.FileMode
		want    Config
		wantErr string // substring of the wanted error; empty wants no error
	}{
		{
			name: "file values are used as a pair",
			file: testKeiYAML,
			want: Config{RuntimeToken: testFileToken, RuntimeControlPlaneURL: testFileURL},
		},
		{
			name: "environment token and URL win, file ignored",
			cfg:  Config{RuntimeToken: testEnvToken, RuntimeControlPlaneURL: testEnvURL},
			file: testKeiYAML,
			want: Config{RuntimeToken: testEnvToken, RuntimeControlPlaneURL: testEnvURL},
		},
		{
			name: "environment URL alone ignores the file, values never mixed",
			cfg:  Config{RuntimeControlPlaneURL: testEnvURL},
			file: testKeiYAML,
			want: Config{RuntimeControlPlaneURL: testEnvURL},
		},
		{
			name: "token source set ignores the file",
			cfg: Config{
				RuntimeTokenSource:     "openshell",
				RuntimeToken:           "openshell:resolve:env:KEI_RUNTIME_TOKEN",
				RuntimeControlPlaneURL: testEnvURL,
			},
			file: testKeiYAML,
			want: Config{
				RuntimeTokenSource:     "openshell",
				RuntimeToken:           "openshell:resolve:env:KEI_RUNTIME_TOKEN",
				RuntimeControlPlaneURL: testEnvURL,
			},
		},
		{
			name: "no file leaves config unchanged",
			cfg:  Config{RuntimeStateDir: "/tmp/state"},
			want: Config{RuntimeStateDir: "/tmp/state"},
		},
		{
			name:    "group-readable file is refused",
			file:    testKeiYAML,
			mode:    0o640,
			wantErr: "chmod 600",
		},
		{
			name:    "only the token is refused",
			file:    tokenOnly,
			wantErr: "only one of runtime_token and control_plane_url",
		},
		{
			name:    "only the URL is refused",
			file:    urlOnly,
			wantErr: "only one of runtime_token and control_plane_url",
		},
		{
			name: "unknown keys are ignored",
			file: testKeiYAML + unknownKeys,
			want: Config{RuntimeToken: testFileToken, RuntimeControlPlaneURL: testFileURL},
		},
		{
			name:    "bad quoting is refused and never echoed",
			file:    "runtime_token: \"" + testFileToken + "\ncontrol_plane_url: \"" + testFileURL + "\"\n",
			wantErr: "bad quoting",
		},
		{
			name:    "a line that is not key: value is refused",
			file:    "runtime_token \"" + testFileToken + "\"\n",
			wantErr: "key: value pair",
		},
		{
			name:    "an oversized file is refused",
			file:    "control_plane_url: \"" + testFileURL + "\"\n" + strings.Repeat("# filler\n", 1<<17),
			wantErr: "larger than",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			writeServeKeiYAML(t, tc.file, tc.mode)
			clearRuntimeEnv(t)
			got, err := applyServeConfigFile(tc.cfg, os.Geteuid())
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("error = nil, want one containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %q, want it to contain %q", err, tc.wantErr)
				}
				// A refusal must never carry a token value.
				for _, secret := range []string{testFileToken, testEnvToken} {
					if strings.Contains(err.Error(), secret) {
						t.Fatalf("error = %q, must not contain the token", err)
					}
				}
				return
			}
			if err != nil {
				t.Fatalf("error = %v, want none", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Values loaded from kei.yaml go into the Config only, never into the
// process environment, so a child process cannot inherit them.
func TestApplyServeConfigFileLeavesEnvironmentAlone(t *testing.T) {
	writeServeKeiYAML(t, testKeiYAML, 0)
	clearRuntimeEnv(t)
	if _, err := applyServeConfigFile(Config{}, os.Geteuid()); err != nil {
		t.Fatalf("error = %v, want none", err)
	}
	for _, key := range []string{"KEI_RUNTIME_TOKEN", "KEI_RUNTIME_CONTROL_PLANE_URL", "KEI_RUNTIME_TOKEN_SOURCE"} {
		if v := os.Getenv(key); v != "" {
			t.Fatalf("%s = %q after the file was read, want it untouched", key, v)
		}
	}
}

// serve exits nonzero with the loader's message when kei.yaml is unusable.
func TestRunServeRefusesBadKeiYAML(t *testing.T) {
	writeServeKeiYAML(t, "runtime_token: \""+testFileToken+"\"\n", 0)
	clearRuntimeEnv(t)
	if code := runServe(nil); code != 1 {
		t.Fatalf("runServe exit = %d, want 1", code)
	}
}

// The ownership check runs on the open file; a caller-supplied uid stands in
// for another user, which a test cannot create a file for.
func TestApplyServeConfigFileRefusesForeignOwner(t *testing.T) {
	writeServeKeiYAML(t, testKeiYAML, 0)
	clearRuntimeEnv(t)
	_, err := applyServeConfigFile(Config{}, os.Geteuid()+1)
	if err == nil {
		t.Fatal("error = nil, want the file refused as not owned by the current user")
	}
	if !strings.Contains(err.Error(), "not owned by the current user") {
		t.Fatalf("error = %q, want it to name the ownership problem", err)
	}
}

// A file that is not a regular file, including a FIFO whose open would
// otherwise block, is refused.
func TestApplyServeConfigFileRefusesNonRegularFile(t *testing.T) {
	for _, name := range []struct {
		title string
		make  func(t *testing.T) string
	}{
		{"directory", func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "kei.yaml")
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			return path
		}},
		{"fifo", func(t *testing.T) string {
			path := filepath.Join(t.TempDir(), "kei.yaml")
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
			return path
		}},
	} {
		t.Run(name.title, func(t *testing.T) {
			path := name.make(t)
			_, err := loadServeKeiYAML(path, os.Geteuid())
			if err == nil {
				t.Fatalf("error = nil, want %s refused as not a regular file", path)
			}
			if !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("error = %q, want it to name the file kind", err)
			}
		})
	}
}
