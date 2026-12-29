package loginkeychain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// jwksBody renders a JWK set with one EC P-256 key for kid.
func jwksBody(t *testing.T, kid string, pub *ecdsa.PublicKey) string {
	t.Helper()
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	jwk := map[string]any{
		"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": kid,
		"x": enc(pub.X.Bytes()), "y": enc(pub.Y.Bytes()),
	}
	body, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func TestJWKSFetchesAndCachesPublishedKeys(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		calls.Add(1)
		fmt.Fprint(w, jwksBody(t, "kid-A", &key.PublicKey))
	}))
	defer srv.Close()

	js := NewJWKS(srv.URL + "/jwks")
	ctx := context.Background()

	got, err := js.PublicKey(ctx, "kid-A")
	if err != nil {
		t.Fatalf("PublicKey(kid-A) error = %v", err)
	}
	if got.X.Cmp(key.PublicKey.X) != 0 || got.Y.Cmp(key.PublicKey.Y) != 0 {
		t.Fatal("PublicKey returned a different key than published")
	}
	// A second lookup of a known kid is served from cache (no refetch).
	if _, err := js.PublicKey(ctx, "kid-A"); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 1 {
		t.Fatalf("fetched the JWKS %d times, want 1 (second lookup cached)", calls.Load())
	}
}

func TestJWKSUnknownKidRefetchesOnceThenErrUnknownKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		fmt.Fprint(w, jwksBody(t, "kid-A", &key.PublicKey))
	}))
	defer srv.Close()

	js := NewJWKS(srv.URL + "/jwks")
	_, err := js.PublicKey(context.Background(), "kid-missing")
	if err == nil {
		t.Fatal("PublicKey(unknown kid) = nil error, want ErrUnknownKey")
	}
	// It should have refetched once to pick up a possible rotation before
	// giving up, but not loop forever.
	if calls.Load() < 1 || calls.Load() > 2 {
		t.Fatalf("fetched %d times for an unknown kid, want 1 or 2", calls.Load())
	}
}

func TestJWKSRejectsNonP256(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A key on the wrong curve must be ignored, never used.
		jwk := map[string]any{"kty": "EC", "crv": "P-384", "kid": "kid-A", "x": "AAAA", "y": "BBBB"}
		body, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
		w.Write(body)
	}))
	defer srv.Close()
	js := NewJWKS(srv.URL + "/jwks")
	if _, err := js.PublicKey(context.Background(), "kid-A"); err == nil {
		t.Fatal("a P-384 key was accepted; want it ignored")
	}
}
