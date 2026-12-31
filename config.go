package connectorruntime

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/secrets"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/statedir"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

type Config struct {
	RuntimeControlPlaneURL string
	RuntimeToken           string
	// RuntimeTokenSource is KEI_RUNTIME_TOKEN_SOURCE: empty (default) when
	// RuntimeToken is the real installation token, "openshell" when it is an
	// OpenShell provider placeholder. Anything else is refused.
	RuntimeTokenSource       string
	RuntimeStateDir          string
	CredentialSyncKeyID      string
	CredentialSyncPrivateKey string
	// CredentialSyncPrivateKeyFile is KEI_CREDENTIAL_SYNC_PRIVATE_KEY_FILE:
	// a file holding the base64 X25519 private key for sync. It wins over the
	// deprecated KEI_CREDENTIAL_SYNC_PRIVATE_KEY environment variable.
	CredentialSyncPrivateKeyFile  string
	CredentialStoreInstallationID string
	ProviderUserID                string
	AuditPath                     string
	// FinalFlushTimeout is KEI_AUDIT_FINAL_FLUSH_TIMEOUT: how long serve and
	// runtime heartbeat try to send the audit queue when they stop.
	FinalFlushTimeout time.Duration
	AuditMaxBytes     int64
	Env               string
	ToolManifestPath  string
	// CredentialRelease is KEI_CREDENTIAL_RELEASE: "legacy" (default) or
	// "identity", where the serve daemon holds session credentials from I11.
	CredentialRelease    string
	CredentialReleaseURL string
	// SessionIdleTTL is KEI_SESSION_IDLE_TTL: how long a named daemon session
	// lives without use (Go duration, default 30m).
	SessionIdleTTL time.Duration
	// SessionMapTTL is KEI_SESSION_MAP_TTL: how long an entry in the trace
	// session map (<state>/sessions.json) is kept after its last use.
	SessionMapTTL time.Duration
	// TokenlessOwnerSession enables omitted-session calls on the local owner socket.
	TokenlessOwnerSession bool
	// LoginSessions is KEI_LOGIN_SESSIONS: when on, `kei-proxy serve` runs a
	// tool call as the user that `kei login` signed in, reading and verifying
	// the stored login token. It is off by default; with it off every
	// decision, session and audit record is exactly as before.
	LoginSessions bool
	// LoginIssuer is KEI_LOGIN_ISSUER: the identity service that issues login
	// tokens. Its published keys (<issuer>/jwks) verify a login token's
	// signature, and its value must equal the token's iss. Used only when
	// LoginSessions is on.
	LoginIssuer string
	// LoginServerURL is KEI_LOGIN_SERVER_URL: the address `kei login` signed in
	// to, whose host names the keychain entry the runtime reads. It is the API
	// address, which differs from the control plane, so it is its own value.
	// Used only when LoginSessions is on.
	LoginServerURL string
	// OmitModelCredentialInListings drops the model API key from
	// GET /v1/model-config and `kei-proxy model profile` before the
	// compatibility window ends (KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false).
	// The zero value keeps the deprecated key.
	OmitModelCredentialInListings bool
	// RuntimeHeartbeatInterval is KEI_RUNTIME_HEARTBEAT_INTERVAL: how often
	// `kei-proxy serve` reports liveness (Go duration, default 1m).
	RuntimeHeartbeatInterval time.Duration
	// ExportableServicePrincipals is KEI_EXPORTABLE_SERVICE_PRINCIPALS: the
	// comma-separated service principal names whose subject token
	// POST /v1/session:subjectToken may return. Empty (default) refuses all.
	ExportableServicePrincipals []string
	// SecretsBackend is KEI_SECRETS_BACKEND: the single secret store this
	// install uses (aws-secrets-manager, azure-key-vault, or
	// gcp-secret-manager). Empty (default) means no secret store; every
	// secret call fails closed.
	SecretsBackend string
	// SessionBlockAlerts is KEI_SESSION_BLOCK_ALERTS=true (proof of concept,
	// default off): `kei-proxy serve` tells the control plane when a user's
	// own connector login is missing or expired.
	SessionBlockAlerts bool
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}

// auditMaxBytesFromEnv reads the local audit spool cap in bytes from
// KEI_PROXY_AUDIT_MAX_BYTES. Unset, malformed, or non-positive values use the
// 100 MiB default, so a typo can never remove the cap.
func auditMaxBytesFromEnv() int64 {
	if v := strings.TrimSpace(os.Getenv("KEI_PROXY_AUDIT_MAX_BYTES")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return defaultAuditMaxBytes
}

const defaultAuditMaxBytes int64 = 100 << 20

// sessionIdleTTLFromEnv reads KEI_SESSION_IDLE_TTL (a Go duration such as
// "45m"). Unset, malformed or non-positive values use pdp.DefaultIdleTTL.
func sessionIdleTTLFromEnv() time.Duration {
	if v := strings.TrimSpace(os.Getenv("KEI_SESSION_IDLE_TTL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return pdp.DefaultIdleTTL
}

// defaultSessionMapTTL keeps a trace session map entry 24 hours after its last
// use. A conversation resumed later gets its trace session ID back from the
// control plane's first answer.
const defaultSessionMapTTL = 24 * time.Hour

const (
	defaultFinalFlushTimeout = 5 * time.Second
	maxFinalFlushTimeout     = 5 * time.Minute
)

// finalFlushTimeoutFromEnv reads KEI_AUDIT_FINAL_FLUSH_TIMEOUT (a Go duration
// such as "20s"). It returns the value to use, and an error if that is not the
// one that was set.
func finalFlushTimeoutFromEnv() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv("KEI_AUDIT_FINAL_FLUSH_TIMEOUT"))
	if v == "" {
		return defaultFinalFlushTimeout, nil
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil || d <= 0:
		return defaultFinalFlushTimeout, fmt.Errorf("KEI_AUDIT_FINAL_FLUSH_TIMEOUT=%q is not a positive duration such as 20s; using %s", v, defaultFinalFlushTimeout)
	case d > maxFinalFlushTimeout:
		return maxFinalFlushTimeout, fmt.Errorf("KEI_AUDIT_FINAL_FLUSH_TIMEOUT=%q is over the maximum; using %s", v, maxFinalFlushTimeout)
	}
	return d, nil
}

// finalFlushTimeout is the configured limit. A bad setting is logged here, once
// per long-lived process, and not by every hook that reads the environment.
func (c Config) finalFlushTimeout() time.Duration {
	if _, err := finalFlushTimeoutFromEnv(); err != nil {
		slog.Warn("runtime_final_flush_timeout_invalid", "error", err)
	}
	if c.FinalFlushTimeout <= 0 {
		return defaultFinalFlushTimeout
	}
	return c.FinalFlushTimeout
}

// sessionMapTTLFromEnv reads KEI_SESSION_MAP_TTL (a Go duration such as
// "168h"). Unset, malformed or non-positive values use defaultSessionMapTTL.
func sessionMapTTLFromEnv() time.Duration {
	if v := strings.TrimSpace(os.Getenv("KEI_SESSION_MAP_TTL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return defaultSessionMapTTL
}

// omitModelCredentialInListingsFromEnv reads
// KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS: false, 0, off or no drops
// the deprecated model API key from the listings now; unset or anything else
// keeps it until the compatibility window ends.
func omitModelCredentialInListingsFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS"))) {
	case "0", "false", "off", "no":
		return true
	default:
		return false
	}
}

// loginSessionsFromEnv reads KEI_LOGIN_SESSIONS. It is off unless explicitly
// set to 1/true/on, so the connected-login behaviour never turns on by
// accident and the default matches today's runtime exactly.
func loginSessionsFromEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("KEI_LOGIN_SESSIONS"))) {
	case "1", "true", "on":
		return true
	default:
		return false
	}
}

func tokenlessOwnerSessionFromEnv() bool {
	value := strings.ToLower(strings.TrimSpace(os.Getenv("KEI_TOKENLESS_OWNER_SESSION")))
	switch value {
	case "1", "true", "on":
		return true
	case "0", "false", "off":
		return false
	default:
		// Server/container deployments opt out by default; local desktop installs
		// opt in. An OpenShell placeholder authenticates nobody, so tokenless calls
		// are the only ones its socket can serve.
		return os.Getenv(runtimetoken.SourceEnv) == runtimetoken.SourceOpenShell ||
			os.Getenv("ENV") != "production" && os.Getenv("KEI_RUNTIME_DEPLOYMENT") != "server"
	}
}

// exportableServicePrincipalsFromEnv reads KEI_EXPORTABLE_SERVICE_PRINCIPALS
// (comma-separated principal names). Blank entries are dropped; unset or empty
// yields nil, which keeps subject token export off.
func exportableServicePrincipalsFromEnv() []string {
	var names []string
	for _, name := range strings.Split(os.Getenv("KEI_EXPORTABLE_SERVICE_PRINCIPALS"), ",") {
		if name = strings.TrimSpace(name); name != "" {
			names = append(names, name)
		}
	}
	return names
}

const defaultRuntimeHeartbeatInterval = time.Minute

// runtimeHeartbeatIntervalFromEnv reads KEI_RUNTIME_HEARTBEAT_INTERVAL (a Go
// duration such as "30s"). Unset, malformed, or sub-second values use the
// one-minute default, the same floor `runtime heartbeat --interval` enforces.
func runtimeHeartbeatIntervalFromEnv() time.Duration {
	if v := strings.TrimSpace(os.Getenv("KEI_RUNTIME_HEARTBEAT_INTERVAL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d >= time.Second {
			return d
		}
	}
	return defaultRuntimeHeartbeatInterval
}

func configFromEnv() Config {
	finalFlushTimeout, _ := finalFlushTimeoutFromEnv()
	return Config{
		RuntimeControlPlaneURL:        os.Getenv("KEI_RUNTIME_CONTROL_PLANE_URL"),
		RuntimeToken:                  os.Getenv("KEI_RUNTIME_TOKEN"),
		RuntimeTokenSource:            os.Getenv(runtimetoken.SourceEnv),
		RuntimeStateDir:               envOr("KEI_RUNTIME_STATE_DIR", statedir.DefaultPathOS()),
		CredentialSyncKeyID:           os.Getenv("KEI_CREDENTIAL_SYNC_KEY_ID"),
		CredentialSyncPrivateKey:      os.Getenv("KEI_CREDENTIAL_SYNC_PRIVATE_KEY"),
		CredentialSyncPrivateKeyFile:  os.Getenv("KEI_CREDENTIAL_SYNC_PRIVATE_KEY_FILE"),
		CredentialStoreInstallationID: os.Getenv("KEI_CREDENTIAL_STORE_INSTALLATION_ID"),
		ProviderUserID:                os.Getenv("KEI_PROXY_PROVIDER_USER"),
		AuditPath:                     os.Getenv("KEI_PROXY_AUDIT"),
		AuditMaxBytes:                 auditMaxBytesFromEnv(),
		Env:                           os.Getenv("ENV"),
		ToolManifestPath:              os.Getenv("KEI_TOOL_MANIFEST"),
		CredentialRelease:             envOr("KEI_CREDENTIAL_RELEASE", CredentialReleaseLegacy),
		CredentialReleaseURL:          os.Getenv("KEI_CREDENTIAL_RELEASE_URL"),
		SessionIdleTTL:                sessionIdleTTLFromEnv(),
		SessionMapTTL:                 sessionMapTTLFromEnv(),
		FinalFlushTimeout:             finalFlushTimeout,
		TokenlessOwnerSession:         tokenlessOwnerSessionFromEnv(),
		LoginSessions:                 loginSessionsFromEnv(),
		LoginIssuer:                   strings.TrimSpace(os.Getenv("KEI_LOGIN_ISSUER")),
		LoginServerURL:                strings.TrimSpace(os.Getenv("KEI_LOGIN_SERVER_URL")),
		OmitModelCredentialInListings: omitModelCredentialInListingsFromEnv(),
		RuntimeHeartbeatInterval:      runtimeHeartbeatIntervalFromEnv(),
		ExportableServicePrincipals:   exportableServicePrincipalsFromEnv(),
		SecretsBackend:                os.Getenv("KEI_SECRETS_BACKEND"),
		SessionBlockAlerts:            os.Getenv("KEI_SESSION_BLOCK_ALERTS") == "true",
	}
}

func (c Config) PolicyStateDir() string     { return c.RuntimeStateDir }
func (c Config) Token() string              { return c.RuntimeToken }
func (c Config) TokenSource() string        { return c.RuntimeTokenSource }
func (c Config) ControlPlaneURL() string    { return c.RuntimeControlPlaneURL }
func (c Config) PolicyAuditPath() string    { return c.AuditPath }
func (c Config) PolicyAuditMaxBytes() int64 { return c.AuditMaxBytes }
func (c Config) SyncKeyID() string          { return c.CredentialSyncKeyID }
func (c Config) SyncPrivateKey() string     { return c.CredentialSyncPrivateKey }
func (c Config) SyncPrivateKeyFile() string { return c.CredentialSyncPrivateKeyFile }

// IsRuntime identifies the customer-hosted installation path.
func (c Config) IsRuntime() bool {
	return c.RuntimeToken != ""
}

// usesPlaceholder reports whether RuntimeToken is an OpenShell placeholder,
// which is not a secret and so never authenticates a local caller.
func (c Config) usesPlaceholder() bool {
	return c.RuntimeTokenSource == runtimetoken.SourceOpenShell
}

// hidePlaceholderFromChildren drops an OpenShell placeholder from this
// process's environment, so a child process does not inherit it.
func hidePlaceholderFromChildren(cfg Config) {
	if cfg.usesPlaceholder() {
		_ = os.Unsetenv("KEI_RUNTIME_TOKEN")
	}
}

// IsProduction reports whether the proxy runs in an environment where the
// control-plane URL must be HTTPS and non-loopback.
func (c Config) IsProduction() bool {
	switch strings.ToLower(c.Env) {
	case "production", "prod", "staging":
		return true
	}
	return false
}

// ValidateRuntimeTokenFormat checks the runtime token is well-formed without
// leaking its value. A malformed token is always a misconfiguration regardless
// of environment.
func ValidateRuntimeTokenFormat(token string) error {
	return keiruntime.ValidateRuntimeTokenFormat(token)
}

// Validate fails closed when runtime-token configuration is malformed. The
// legacy in-cluster relay mode is gone, so commands that need a runtime token
// report it when no token is configured.
func (c Config) Validate() error {
	if err := secrets.ValidateBackendName(c.SecretsBackend); err != nil {
		return err
	}
	if err := runtimetoken.ValidateSource(c.RuntimeTokenSource); err != nil {
		return err
	}
	if !c.IsRuntime() {
		return nil
	}
	if _, present := os.LookupEnv("KEI_HARNESS_TOKEN"); present {
		return errors.New("KEI_HARNESS_TOKEN is unsupported; use KEI_RUNTIME_TOKEN")
	}
	if err := runtimetoken.Validate(c.RuntimeTokenSource, c.RuntimeToken); err != nil {
		return err
	}
	if c.RuntimeControlPlaneURL == "" {
		return errors.New("KEI_RUNTIME_CONTROL_PLANE_URL is required when KEI_RUNTIME_TOKEN is set")
	}
	if err := keiruntime.ValidatePolicyControlPlaneURL(c.RuntimeControlPlaneURL, !c.IsProduction()); err != nil {
		return fmt.Errorf("KEI_RUNTIME_CONTROL_PLANE_URL is invalid: %w", err)
	}
	if c.usesPlaceholder() && c.CredentialReleaseURL != "" &&
		strings.TrimRight(c.CredentialReleaseURL, "/") != strings.TrimRight(c.RuntimeControlPlaneURL, "/") {
		return errors.New("KEI_CREDENTIAL_RELEASE_URL must be unset or the control plane when " +
			runtimetoken.SourceEnv + "=" + runtimetoken.SourceOpenShell + ": the placeholder goes to no other host")
	}
	if c.LoginSessions {
		// The issuer decides whose keys are trusted and the login address names
		// the keychain entry, so both must be set and reachable only over a safe
		// scheme (HTTPS, or loopback HTTP outside production), as the control
		// plane is.
		allowLoopbackHTTP := !c.IsProduction()
		if c.LoginIssuer == "" {
			return errors.New("KEI_LOGIN_ISSUER is required when KEI_LOGIN_SESSIONS is on")
		}
		if err := keiruntime.ValidatePolicyControlPlaneURL(c.LoginIssuer, allowLoopbackHTTP); err != nil {
			return fmt.Errorf("KEI_LOGIN_ISSUER is invalid: %w", err)
		}
		if c.LoginServerURL == "" {
			return errors.New("KEI_LOGIN_SERVER_URL is required when KEI_LOGIN_SESSIONS is on")
		}
		if err := keiruntime.ValidatePolicyControlPlaneURL(c.LoginServerURL, allowLoopbackHTTP); err != nil {
			return fmt.Errorf("KEI_LOGIN_SERVER_URL is invalid: %w", err)
		}
	}
	return nil
}
