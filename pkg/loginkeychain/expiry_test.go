package loginkeychain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// TestExpiryOfReadsTheTokensOwnExp reads exp from the token without verifying
// its signature, so a live decision can check expiry cheaply.
func TestExpiryOfReadsTheTokensOwnExp(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	want := time.Now().Add(42 * time.Minute).Truncate(time.Second)
	raw := mint(t, key, "kid-exp", mintClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "u-exp",
			ExpiresAt: jwt.NewNumericDate(want),
		},
		Typ: "cli",
	})
	got, ok := ExpiryOf(raw)
	if !ok {
		t.Fatal("ExpiryOf returned ok=false for a token with exp")
	}
	if !got.Equal(want) {
		t.Fatalf("ExpiryOf = %v, want %v", got, want)
	}
}

func TestExpiryOfReportsNoExp(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	// A token with no exp claim.
	raw := mint(t, key, "kid-noexp", mintClaims{
		RegisteredClaims: jwt.RegisteredClaims{Subject: "u-noexp"},
		Typ:              "cli",
	})
	if _, ok := ExpiryOf(raw); ok {
		t.Fatal("ExpiryOf returned ok=true for a token without exp")
	}
}

func TestExpiryOfRejectsJunk(t *testing.T) {
	for _, raw := range []string{"", "not-a-jwt", "a.b", "a.b.c", "header.%%%.sig"} {
		if _, ok := ExpiryOf(raw); ok {
			t.Fatalf("ExpiryOf(%q) returned ok=true, want false", raw)
		}
	}
}
