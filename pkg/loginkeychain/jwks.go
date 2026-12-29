package loginkeychain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

// minUnknownKidRefetch is the shortest pause between key-set fetches triggered
// by an unknown kid, so a burst of tokens with unknown kids — or a slow or
// down key server — is not hit once per token.
const minUnknownKidRefetch = 10 * time.Second

// JWKS fetches the identity service's published ES256 signing keys from its
// JWK set endpoint and resolves them by kid. Keys are cached; a lookup for an
// unknown kid refetches (to pick up a rotation) before giving up, but no more
// often than minUnknownKidRefetch.
type JWKS struct {
	url    string
	client *http.Client

	mu          sync.Mutex
	keys        map[string]*ecdsa.PublicKey
	fetched     time.Time
	lastAttempt time.Time
	ttl         time.Duration
	now         func() time.Time
}

// NewJWKS returns a JWKS reading the key set at url (the identity service's
// /jwks). It fetches lazily on the first lookup.
func NewJWKS(url string) *JWKS {
	return &JWKS{
		url:    url,
		client: &http.Client{Timeout: 10 * time.Second},
		keys:   map[string]*ecdsa.PublicKey{},
		ttl:    5 * time.Minute,
		now:    time.Now,
	}
}

// PublicKey returns the published key for kid, fetching the set if needed.
func (j *JWKS) PublicKey(ctx context.Context, kid string) (*ecdsa.PublicKey, error) {
	if key := j.cached(kid); key != nil {
		return key, nil
	}
	if !j.beginRefetch() {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKey, kid)
	}
	if err := j.refresh(ctx); err != nil {
		return nil, err
	}
	if key := j.cached(kid); key != nil {
		return key, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownKey, kid)
}

// beginRefetch reports whether a fresh fetch is allowed now, recording the
// attempt. It throttles fetches for unknown kids to one per minUnknownKidRefetch.
func (j *JWKS) beginRefetch() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.lastAttempt.IsZero() && j.now().Sub(j.lastAttempt) < minUnknownKidRefetch {
		return false
	}
	j.lastAttempt = j.now()
	return true
}

func (j *JWKS) cached(kid string) *ecdsa.PublicKey {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.now().Sub(j.fetched) > j.ttl {
		return nil
	}
	return j.keys[kid]
}

func (j *JWKS) refresh(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, j.url, nil)
	if err != nil {
		return fmt.Errorf("fetch signing keys: %w", err)
	}
	resp, err := j.client.Do(req)
	if err != nil {
		return fmt.Errorf("fetch signing keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("fetch signing keys: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("fetch signing keys: %w", err)
	}
	keys, err := parseJWKS(body)
	if err != nil {
		return err
	}
	j.mu.Lock()
	j.keys = keys
	j.fetched = j.now()
	j.mu.Unlock()
	return nil
}

// jwk is one JSON Web Key; only EC P-256 signing keys are used.
type jwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	Kid string `json:"kid"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS reads a JWK set, keeping only well-formed EC P-256 keys. A key on
// another curve or type is skipped, never used.
func parseJWKS(body []byte) (map[string]*ecdsa.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse signing keys: %w", err)
	}
	keys := map[string]*ecdsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "EC" || k.Crv != "P-256" || k.Kid == "" {
			continue
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			continue
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			continue
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
			continue
		}
		keys[k.Kid] = pub
	}
	return keys, nil
}
