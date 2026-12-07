// Package runtimetoken checks KEI_RUNTIME_TOKEN and keeps it inside requests
// to the Kei control plane. The token is either the real installation
// credential or, with KEI_RUNTIME_TOKEN_SOURCE=openshell, a placeholder that
// OpenShell's proxy swaps for the real one outside the sandbox.
package runtimetoken

import (
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// SourceEnv says what KEI_RUNTIME_TOKEN holds. Unset is the real token.
	SourceEnv = "KEI_RUNTIME_TOKEN_SOURCE"
	// SourceOpenShell is an OpenShell provider placeholder.
	SourceOpenShell = "openshell"
)

// placeholderRe is the value OpenShell gives a sandbox for the provider
// variable KEI_RUNTIME_TOKEN: openshell:resolve:env:, then nothing, v<revision>_
// or s<64 hex handle>_, then the variable's name (OpenShell v0.1.11,
// crates/openshell-core/src/secrets.rs, placeholder_for_env_key*).
var placeholderRe = regexp.MustCompile(`^openshell:resolve:env:(?:v([1-9][0-9]*)_|s[0-9a-f]{64}_)?KEI_RUNTIME_TOKEN$`)

// IsPlaceholder reports whether token is exactly an OpenShell placeholder for
// KEI_RUNTIME_TOKEN. A placeholder is not a secret.
func IsPlaceholder(token string) bool {
	m := placeholderRe.FindStringSubmatch(token)
	if m == nil {
		return false
	}
	if m[1] == "" {
		return true
	}
	_, err := strconv.ParseUint(m[1], 10, 64)
	return err == nil
}

// ValidateSource refuses any KEI_RUNTIME_TOKEN_SOURCE but unset and openshell.
func ValidateSource(source string) error {
	if source != "" && source != SourceOpenShell {
		return errors.New(SourceEnv + " must be unset or " + SourceOpenShell)
	}
	return nil
}

// Validate checks that token is what source says it is. Errors never carry
// the token.
func Validate(source, token string) error {
	if err := ValidateSource(source); err != nil {
		return err
	}
	if token == "" {
		return errors.New("KEI_RUNTIME_TOKEN must not be empty")
	}
	if source == SourceOpenShell {
		if !IsPlaceholder(token) {
			return errors.New("KEI_RUNTIME_TOKEN must be an OpenShell placeholder for KEI_RUNTIME_TOKEN when " + SourceEnv + "=" + SourceOpenShell + "; a real token must not be in the sandbox")
		}
		return nil
	}
	if !strings.HasPrefix(token, "kh_live_") {
		return errors.New("KEI_RUNTIME_TOKEN must start with kh_live_")
	}
	if len(token) < 20 {
		return errors.New("KEI_RUNTIME_TOKEN is too short")
	}
	return nil
}

// NewHTTPClient returns the client for control-plane requests that carry the
// runtime token. A request that carries a placeholder never follows a
// redirect; any other request follows net/http's default policy.
func NewHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: checkRedirect}
}

func checkRedirect(_ *http.Request, via []*http.Request) error {
	if IsPlaceholder(strings.TrimPrefix(via[0].Header.Get("Authorization"), "Bearer ")) {
		return http.ErrUseLastResponse
	}
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	return nil
}

// SetSocketAuthorization authenticates a request to the local serve daemon.
// A placeholder proves nothing to the daemon and is for the control plane
// only, so it is not sent: the call is tokenless.
func SetSocketAuthorization(req *http.Request, token string) {
	if !IsPlaceholder(token) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}
