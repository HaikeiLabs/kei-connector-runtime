// Package loginkeychain reads and verifies the token that `kei login` stored,
// so that `kei-proxy serve` can run a tool call as the signed-in user. It
// reads the token the same way the kei CLI stores it (the OS keychain, then a
// file fallback) and verifies it against the identity service's published
// signing keys. The token is treated as a secret: it is never logged, printed
// or placed in an error.
package loginkeychain

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zalando/go-keyring"
)

// Keychain names match the kei CLI (kei-cli internal/app/app.go), so the
// runtime reads the same entry `kei login` wrote.
const (
	keychainService       = "kei"
	legacyKeychainService = "kei-cli"
)

// ErrNoToken reports that no `kei login` token is stored for the server.
var ErrNoToken = errors.New("no kei login token stored")

// KeySource returns the identity service's published ES256 public key for a
// signing key id (the token header's kid).
type KeySource interface {
	PublicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error)
}

// Options configures a Keychain. In production only ServerURL, Issuer, OrgID
// and Keys are set; the rest default. Tests inject KeyringGet, HomeDir and Now
// so they never read this machine's real keychain or wall clock.
type Options struct {
	// ServerURL is the login address `kei login` signed in to (the API
	// address); its host is the keychain account, matching the CLI. This is
	// not the control-plane address, which differs.
	ServerURL string
	// Issuer is the token issuer (iss) to require: the identity service.
	Issuer string
	// OrgID is the organization the installation belongs to; the token's
	// org_id must match it. Empty skips the check (not recommended).
	OrgID string
	// OrgIDFunc resolves the installation's organization at Verify time, for
	// when it is known only after the runtime learns its identity. It wins
	// over OrgID when it returns a non-empty value.
	OrgIDFunc func() string
	// Keys resolves the identity service's published signing keys by kid.
	Keys KeySource

	// KeyringGet reads the OS keychain; nil uses go-keyring.
	KeyringGet func(service, account string) (string, error)
	// HomeDir overrides the home directory for the token-file fallback.
	HomeDir string
	// Now overrides the clock for expiry checks.
	Now func() time.Time
}

// Keychain reads and verifies the `kei login` token.
type Keychain struct {
	serverURL  string
	issuer     string
	orgID      string
	orgIDFunc  func() string
	keys       KeySource
	keyringGet func(service, account string) (string, error)
	homeDir    string
	now        func() time.Time
}

// ForServe builds the Keychain that `kei-proxy serve` injects when login
// sessions are on. It reads the login token stored for loginServerURL (the
// address `kei login` used, not the control plane) and verifies it against the
// identity service at issuer, whose published keys live at <issuer>/jwks,
// requiring the organization orgID reports. Keeping the wiring here lets the
// serve command only call this one constructor.
func ForServe(loginServerURL, issuer string, orgID func() string) *Keychain {
	return New(Options{
		ServerURL: loginServerURL,
		Issuer:    issuer,
		OrgIDFunc: orgID,
		Keys:      NewJWKS(strings.TrimRight(issuer, "/") + "/jwks"),
	})
}

// New returns a Keychain. It never touches the keychain or the network until
// Token or Verify is called.
func New(o Options) *Keychain {
	get := o.KeyringGet
	if get == nil {
		get = keyring.Get
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	return &Keychain{
		serverURL:  o.ServerURL,
		issuer:     o.Issuer,
		orgID:      o.OrgID,
		orgIDFunc:  o.OrgIDFunc,
		keys:       o.Keys,
		keyringGet: get,
		homeDir:    o.HomeDir,
		now:        now,
	}
}

// Token returns the stored `kei login` token, trying the current keychain
// service, then the legacy one, then the file fallback — the same chain and
// names the CLI uses. It returns ErrNoToken when none is stored. The token is
// never logged or placed in an error.
func (k *Keychain) Token() (string, error) {
	account := keychainAccount(k.serverURL)
	if tok, err := k.keyringGet(keychainService, account); err == nil && tok != "" {
		return tok, nil
	}
	if tok, err := k.keyringGet(legacyKeychainService, account); err == nil && tok != "" {
		return tok, nil
	}
	if tok, err := k.tokenFile(); err == nil && tok != "" {
		return tok, nil
	}
	return "", ErrNoToken
}

// tokenFile reads the CLI's file fallback at ~/.config/kei/tokens/<host>.
func (k *Keychain) tokenFile() (string, error) {
	home := k.homeDir
	if home == "" {
		h, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		home = h
	}
	path := filepath.Join(home, ".config", "kei", "tokens", tokenFileAccount(k.serverURL))
	// The CLI writes the token file 0600 and owned by the user. Refuse one that
	// others can read or write, that belongs to another user, or that is a
	// symlink, so a token cannot be read from, or planted in, a loosened file.
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("login token file is not a regular file")
	}
	if err := ownedAndPrivate(info); err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

// keychainAccount derives the keychain account from the server URL: its host,
// as the CLI does.
func keychainAccount(serverURL string) string {
	parsed, err := url.Parse(serverURL)
	if err != nil || parsed.Host == "" {
		return serverURL
	}
	return parsed.Host
}

// tokenFileAccount derives the file-fallback name from the server URL, matching
// the CLI's filesystem-safe encoding of the host.
func tokenFileAccount(serverURL string) string {
	parsed, err := url.Parse(serverURL)
	if err != nil || parsed.Host == "" {
		return strings.NewReplacer("/", "_", ":", "_", "?", "_", "#", "_", " ", "_", "\\", "_").Replace(serverURL)
	}
	return strings.NewReplacer(":", "_", "/", "_", "\\", "_").Replace(parsed.Host)
}
