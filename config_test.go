package connectorruntime

import (
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/statedir"
)

func TestValidateRuntimeTokenFormatAcceptsValidToken(t *testing.T) {
	token := "kh_live_abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	if err := ValidateRuntimeTokenFormat(token); err != nil {
		t.Fatalf("ValidateRuntimeTokenFormat(...) = %v", err)
	}
}

func TestValidateRuntimeTokenFormatRejectsEmpty(t *testing.T) {
	if err := ValidateRuntimeTokenFormat(""); err == nil {
		t.Fatal("expected error for empty token")
	}
}

func TestValidateRuntimeTokenFormatRejectsNonStandardPrefix(t *testing.T) {
	if err := ValidateRuntimeTokenFormat("runtime-token-1234567890abcde"); err == nil {
		t.Fatal("expected error for non-standard token prefix")
	}
}

func TestValidateRuntimeTokenFormatRejectsShortToken(t *testing.T) {
	if err := ValidateRuntimeTokenFormat("short"); err == nil {
		t.Fatal("expected error for token that is too short")
	}
}

func TestConfigFromEnvDoesNotEnableRuntimeWithoutCanonicalToken(t *testing.T) {
	cfg := configFromEnv()
	if cfg.RuntimeToken != "" {
		t.Fatal("RuntimeToken should be empty when KEI_RUNTIME_TOKEN is not set")
	}
	if cfg.IsRuntime() {
		t.Fatal("IsRuntime should be false when KEI_RUNTIME_TOKEN is not set")
	}
}

func TestRuntimeValidateAcceptsValidToken(t *testing.T) {
	cfg := Config{
		RuntimeToken:           "kh_live_runtime_test_token_1234567890",
		RuntimeControlPlaneURL: "https://control-plane.example.test",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected no error: %v", err)
	}
}

func TestRuntimeValidateRequiresHTTPSExceptNonProductionLoopback(t *testing.T) {
	base := Config{RuntimeToken: "kh_live_runtime_test_token_1234567890"}
	for _, tc := range []struct {
		name, url, env string
		wantErr        bool
	}{{"external HTTP", "http://control.example", "development", true}, {"loopback HTTP", "http://127.0.0.1:8080", "development", false}, {"production loopback HTTP", "http://127.0.0.1:8080", "production", true}, {"HTTPS", "https://control.example", "production", false}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			cfg.RuntimeControlPlaneURL = tc.url
			cfg.Env = tc.env
			if err := cfg.Validate(); (err != nil) != tc.wantErr {
				t.Fatalf("Validate() err=%v wantErr=%v", err, tc.wantErr)
			}
		})
	}
}

func TestLoginSessionsConfigDefaultsOff(t *testing.T) {
	t.Setenv("KEI_LOGIN_SESSIONS", "")
	if configFromEnv().LoginSessions {
		t.Fatal("login sessions must default to off")
	}
	// Default off must not depend on the deployment: unlike tokenless owner
	// sessions, a local desktop install does not turn it on.
	t.Setenv("ENV", "development")
	t.Setenv("KEI_RUNTIME_DEPLOYMENT", "")
	if configFromEnv().LoginSessions {
		t.Fatal("login sessions must stay off even on a local install until set")
	}
	for _, on := range []string{"1", "true", "on"} {
		t.Setenv("KEI_LOGIN_SESSIONS", on)
		if !configFromEnv().LoginSessions {
			t.Fatalf("KEI_LOGIN_SESSIONS=%q should enable login sessions", on)
		}
	}
	for _, off := range []string{"0", "false", "off", "maybe"} {
		t.Setenv("KEI_LOGIN_SESSIONS", off)
		if configFromEnv().LoginSessions {
			t.Fatalf("KEI_LOGIN_SESSIONS=%q should leave login sessions off", off)
		}
	}
}

func TestTokenlessOwnerSessionConfig(t *testing.T) {
	t.Setenv("ENV", "development")
	t.Setenv("KEI_RUNTIME_DEPLOYMENT", "")
	t.Setenv("KEI_TOKENLESS_OWNER_SESSION", "")
	if !configFromEnv().TokenlessOwnerSession {
		t.Fatal("local default should enable tokenless owner sessions")
	}
	t.Setenv("ENV", "production")
	if configFromEnv().TokenlessOwnerSession {
		t.Fatal("production default should disable tokenless owner sessions")
	}
	t.Setenv("KEI_TOKENLESS_OWNER_SESSION", "true")
	if !configFromEnv().TokenlessOwnerSession {
		t.Fatal("explicit true should enable tokenless owner sessions")
	}
	t.Setenv("KEI_TOKENLESS_OWNER_SESSION", "false")
	if configFromEnv().TokenlessOwnerSession {
		t.Fatal("explicit false should disable tokenless owner sessions")
	}
}

func TestConfigFromEnvSetsDefaultRuntimeStateDir(t *testing.T) {
	t.Setenv("KEI_RUNTIME_STATE_DIR", "")
	cfg := configFromEnv()
	if cfg.RuntimeStateDir != statedir.DefaultPathOS() {
		t.Fatalf("RuntimeStateDir = %q, want default %q", cfg.RuntimeStateDir, statedir.DefaultPathOS())
	}
}

func TestConfigFromEnvReadsRuntimeStateDirFromEnv(t *testing.T) {
	t.Setenv("KEI_RUNTIME_STATE_DIR", "/custom/state")
	cfg := configFromEnv()
	if cfg.RuntimeStateDir != "/custom/state" {
		t.Fatalf("RuntimeStateDir = %q, want /custom/state", cfg.RuntimeStateDir)
	}
}

func TestAuditMaxBytesFromEnv(t *testing.T) {
	cases := map[string]int64{
		"":         defaultAuditMaxBytes,
		"5242880":  5242880,
		"0":        defaultAuditMaxBytes,
		"-1":       defaultAuditMaxBytes,
		"100MB":    defaultAuditMaxBytes,
		" 123456 ": 123456,
	}
	for in, want := range cases {
		t.Setenv("KEI_PROXY_AUDIT_MAX_BYTES", in)
		if got := configFromEnv().AuditMaxBytes; got != want {
			t.Errorf("KEI_PROXY_AUDIT_MAX_BYTES=%q -> %d, want %d", in, got, want)
		}
	}
	if defaultAuditMaxBytes != 100<<20 {
		t.Errorf("default cap = %d, want 100 MiB", defaultAuditMaxBytes)
	}
}

func TestLoginSessionsValidationRequiresSafeIssuerAndServer(t *testing.T) {
	const tok = "kh_live_runtime_test_token_1234567890"
	base := func() Config {
		return Config{
			RuntimeToken:           tok,
			RuntimeControlPlaneURL: "https://runtime.haikeilabs.com",
			Env:                    "production",
			LoginSessions:          true,
			LoginIssuer:            "https://id.haikeilabs.com",
			LoginServerURL:         "https://api.haikeilabs.com",
		}
	}
	if err := base().Validate(); err != nil {
		t.Fatalf("a valid login config failed Validate: %v", err)
	}
	// Off: issuer and server are not required.
	off := base()
	off.LoginSessions = false
	off.LoginIssuer = ""
	off.LoginServerURL = ""
	if err := off.Validate(); err != nil {
		t.Fatalf("Validate with the setting off: %v", err)
	}
	// On but empty issuer: refused.
	noIss := base()
	noIss.LoginIssuer = ""
	if err := noIss.Validate(); err == nil {
		t.Fatal("empty KEI_LOGIN_ISSUER with the setting on was accepted")
	}
	// On but empty server address: refused.
	noSrv := base()
	noSrv.LoginServerURL = ""
	if err := noSrv.Validate(); err == nil {
		t.Fatal("empty KEI_LOGIN_SERVER_URL with the setting on was accepted")
	}
	// Plain http in production: refused for both.
	for _, mut := range []func(*Config){
		func(c *Config) { c.LoginIssuer = "http://id.haikeilabs.com" },
		func(c *Config) { c.LoginServerURL = "http://api.haikeilabs.com" },
	} {
		c := base()
		mut(&c)
		if err := c.Validate(); err == nil {
			t.Fatal("plain http was accepted in production")
		}
	}
	// Loopback http is allowed outside production.
	dev := base()
	dev.Env = "local"
	dev.RuntimeControlPlaneURL = "http://127.0.0.1:8080"
	dev.LoginIssuer = "http://127.0.0.1:9000"
	dev.LoginServerURL = "http://127.0.0.1:9001"
	if err := dev.Validate(); err != nil {
		t.Fatalf("loopback http outside production was refused: %v", err)
	}
}
