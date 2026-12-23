package auditcrypto

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
)

// Recipient represents a single age public key from the control plane.
type Recipient struct {
	KeyID     string `json:"key_id"`
	PublicKey string `json:"public_key"`
	Kind      string `json:"kind"` // "customer" or "escrow"
}

type fetchResponse struct {
	Recipients  []Recipient `json:"recipients"`
	DigestKeyID string      `json:"digest_key_id"`
	DigestKey   string      `json:"digest_key"` // base64-encoded 32 bytes
	ExpiresAt   string      `json:"expires_at"` // RFC3339
}

type cachedData struct {
	recipients  []Recipient
	digestKey   []byte // raw 32 bytes, nil if absent
	digestKeyID string
	expiresAt   time.Time
}

// Provider fetches and caches audit encryption recipients + digest key from
// the control plane, and provides Digest and Encrypt operations.
// It is safe for concurrent use.
type Provider struct {
	mu            sync.Mutex
	baseURL       string
	token         string
	httpClient    *http.Client
	cached        *cachedData
	escrowEnabled bool
	// retryAt is when a fetch may run again after a failed one.
	retryAt time.Time
}

// fetchBackoff is how long a failed fetch is not retried, so callers on a
// request path (the MCP route) do not each wait for an unreachable control
// plane. The existing cache, if any, keeps serving meanwhile.
const fetchBackoff = 30 * time.Second

// NewProvider creates a Provider that fetches material from baseURL using
// the given runtime token for authentication.
func NewProvider(baseURL, token string) *Provider {
	return &Provider{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
		httpClient: runtimetoken.NewHTTPClient(10 * time.Second),
	}
}

// SetEscrowEnabled controls whether escrow-kind recipients are included in
// encryption (default off). This is plumbing only; escrow is opt-in, and only
// ever beside a customer recipient.
func (p *Provider) SetEscrowEnabled(enabled bool) { p.escrowEnabled = enabled }

// Digest computes a keyed HMAC-SHA256 digest of canonicalJSON using the
// cached digest key. If no digest key is available (fetch failed or not
// yet retrieved), it falls back to plain SHA-256 (old behavior).
// The returned digest is prefixed with "hmac-sha256:" or "sha256:".
func (p *Provider) Digest(canonicalJSON []byte) (digest, keyID string) {
	d := p.NewDigest()
	_, _ = d.Write(canonicalJSON)
	return d.Sum()
}

// Digester computes a digest of bytes that arrive in parts.
type Digester struct {
	hash.Hash
	prefix, keyID string
}

// Sum returns the digest of the bytes written so far and the ID of its key.
func (d *Digester) Sum() (digest, keyID string) {
	return d.prefix + hex.EncodeToString(d.Hash.Sum(nil)), d.keyID
}

// PlainDigest starts a digest without a key.
func PlainDigest() *Digester { return &Digester{Hash: sha256.New(), prefix: "sha256:"} }

// NewDigest starts a digest under the cached key, or a plain one without it,
// as Digest does.
func (p *Provider) NewDigest() *Digester {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.ensureFresh(ctx)

	p.mu.Lock()
	cached := p.cached
	p.mu.Unlock()

	if cached != nil && cached.digestKey != nil {
		return &Digester{Hash: hmac.New(sha256.New, cached.digestKey), prefix: "hmac-sha256:", keyID: cached.digestKeyID}
	}
	return PlainDigest()
}

// Encrypt encrypts canonicalJSON to all active (customer + optionally escrow)
// recipients using age multi-recipient X25519 encryption. Returns the
// base64-encoded age-armored ciphertext and the list of recipient key IDs.
// Without a customer recipient both values are empty (digest-only mode), whatever
// escrow recipients there are.
func (p *Provider) Encrypt(canonicalJSON []byte) (ciphertext string, keyIDs []string) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = p.ensureFresh(ctx)
	return p.EncryptCached(canonicalJSON)
}

// EncryptCached is Encrypt with the recipients already in memory. It never
// contacts the control plane, so it is safe while a caller waits for an
// authorization decision. Pair it with KeepFresh: with nothing loaded yet both
// values are empty.
func (p *Provider) EncryptCached(canonicalJSON []byte) (ciphertext string, keyIDs []string) {
	p.mu.Lock()
	cached := p.cached
	p.mu.Unlock()

	if cached == nil {
		return "", nil
	}

	active := make([]Recipient, 0, len(cached.recipients))
	hasCustomer := false
	for _, r := range cached.recipients {
		if r.Kind == "customer" || (p.escrowEnabled && r.Kind == "escrow") {
			active = append(active, r)
			hasCustomer = hasCustomer || r.Kind == "customer"
		}
	}
	if !hasCustomer {
		return "", nil
	}

	ageRecipients := make([]age.Recipient, len(active))
	keyIDs = make([]string, len(active))
	for i, r := range active {
		rec, err := age.ParseX25519Recipient(r.PublicKey)
		if err != nil {
			return "", nil
		}
		ageRecipients[i] = rec
		keyIDs[i] = r.KeyID
	}

	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, ageRecipients...)
	if err != nil {
		return "", nil
	}
	if _, err := w.Write(canonicalJSON); err != nil {
		return "", nil
	}
	if err := w.Close(); err != nil {
		return "", nil
	}

	return base64.StdEncoding.EncodeToString(buf.Bytes()), keyIDs
}

// KeepFresh loads the recipients now and renews them in the background as they
// expire, until ctx ends or stop is called. stop blocks until the refresh has
// finished.
func (p *Provider) KeepFresh(ctx context.Context) (stop func()) {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(fetchBackoff)
		defer ticker.Stop()
		for {
			_ = p.ensureFresh(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}

// ensureFresh fetches new material from the control plane if the cache is
// empty or expired. On fetch failure, the existing cache (if any) is kept.
func (p *Provider) ensureFresh(ctx context.Context) error {
	p.mu.Lock()
	if p.cached != nil && time.Now().Before(p.cached.expiresAt) {
		p.mu.Unlock()
		return nil
	}
	if time.Now().Before(p.retryAt) {
		p.mu.Unlock()
		return errors.New("auditcrypto: fetch backing off after a failure")
	}
	p.mu.Unlock()

	resp, err := p.fetch(ctx)
	if err != nil {
		p.mu.Lock()
		p.retryAt = time.Now().Add(fetchBackoff)
		p.mu.Unlock()
		return err
	}

	p.mu.Lock()
	p.cached = resp
	p.mu.Unlock()
	return nil
}

func (p *Provider) fetch(ctx context.Context) (*cachedData, error) {
	u := p.baseURL + "/api/v1/runtime/audit-encryption-recipients"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+p.token)

	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	var fr fetchResponse
	if err := json.NewDecoder(resp.Body).Decode(&fr); err != nil {
		return nil, err
	}

	var expiresAt time.Time
	if fr.ExpiresAt != "" {
		expiresAt, _ = time.Parse(time.RFC3339, fr.ExpiresAt)
	}
	if expiresAt.IsZero() || expiresAt.Before(time.Now()) {
		expiresAt = time.Now().Add(5 * time.Minute)
	}

	var digestKey []byte
	if fr.DigestKey != "" {
		digestKey, _ = base64.StdEncoding.DecodeString(fr.DigestKey)
	}

	return &cachedData{
		recipients:  fr.Recipients,
		digestKey:   digestKey,
		digestKeyID: fr.DigestKeyID,
		expiresAt:   expiresAt,
	}, nil
}

// Decrypt decrypts a base64-encoded age-armored ciphertext using the given
// identity. It is exported for testing only.
func Decrypt(ciphertextB64 string, identity *age.X25519Identity) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	r, err := age.Decrypt(strings.NewReader(string(ciphertext)), identity)
	if err != nil {
		return nil, fmt.Errorf("age decrypt: %w", err)
	}
	return io.ReadAll(r)
}
