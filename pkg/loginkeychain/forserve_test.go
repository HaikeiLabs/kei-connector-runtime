package loginkeychain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestForServeVerifiesAgainstPublishedKeysEndToEnd wires ForServe to a stand-in
// identity service that publishes one key at /jwks, and verifies a made-up cli
// login token through it — the path serve uses with the setting on.
func TestForServeVerifiesAgainstPublishedKeysEndToEnd(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/jwks" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, jwksBody(t, "kid-A", &key.PublicKey))
	}))
	defer idp.Close()

	kc := ForServe("https://catalog.example.com", idp.URL, func() string { return "org_live" })

	now := time.Now()
	raw := signCLI(t, key, "kid-A", idp.URL, "user_e2e", "org_live", now)
	user, err := kc.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("ForServe Verify error = %v", err)
	}
	if user != "user_e2e" {
		t.Fatalf("ForServe Verify user = %q, want user_e2e", user)
	}

	// A token for another organization is refused through the same wiring.
	other := signCLI(t, key, "kid-A", idp.URL, "user_e2e", "org_other", now)
	if _, err := kc.Verify(context.Background(), other); err == nil {
		t.Fatal("ForServe accepted a token for another organization")
	}
}

func signCLI(t *testing.T, key *ecdsa.PrivateKey, kid, issuer, user, org string, now time.Time) string {
	t.Helper()
	return mint(t, key, kid, mintClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    issuer,
			Subject:   user,
			Audience:  jwt.ClaimStrings{"kei-api"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "jti-e2e",
		},
		Typ:   "cli",
		OrgID: org,
	})
}
