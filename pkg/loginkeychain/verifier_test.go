package loginkeychain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	testIssuer = "https://id.example.com"
	testOrg    = "org_123"
	testKID    = "kid-1"
)

// fakeKeys returns one public key for one kid; any other kid is unknown.
type fakeKeys struct {
	kid string
	pub *ecdsa.PublicKey
}

func (f fakeKeys) PublicKey(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
	if kid == f.kid {
		return f.pub, nil
	}
	return nil, ErrUnknownKey
}

// mintClaims are the claims of a made-up cli login token.
type mintClaims struct {
	jwt.RegisteredClaims
	Typ   string `json:"typ"`
	OrgID string `json:"org_id,omitempty"`
}

// mint signs a made-up token with key and kid. Used only in tests.
func mint(t *testing.T, key *ecdsa.PrivateKey, kid string, c mintClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, c)
	tok.Header["kid"] = kid
	raw, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign made-up token: %v", err)
	}
	return raw
}

func goodClaims(now time.Time) mintClaims {
	return mintClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    testIssuer,
			Subject:   "user_42",
			Audience:  jwt.ClaimStrings{"kei-api"},
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        "jti-1",
		},
		Typ:   "cli",
		OrgID: testOrg,
	}
}

func newTestKeychain(t *testing.T, key *ecdsa.PrivateKey, now time.Time) *Keychain {
	t.Helper()
	return New(Options{
		ServerURL: "https://catalog.example.com",
		Issuer:    testIssuer,
		OrgID:     testOrg,
		Keys:      fakeKeys{kid: testKID, pub: &key.PublicKey},
		Now:       func() time.Time { return now },
	})
}

func TestVerifyAcceptsAValidCLILoginTokenAndReturnsTheUser(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	kc := newTestKeychain(t, key, now)
	raw := mint(t, key, testKID, goodClaims(now))

	user, err := kc.Verify(context.Background(), raw)
	if err != nil {
		t.Fatalf("Verify() error = %v, want nil", err)
	}
	if user != "user_42" {
		t.Fatalf("Verify() user = %q, want user_42", user)
	}
}

func TestVerifyRejects(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()

	tests := []struct {
		name string
		raw  func() string
	}{
		{"wrong type", func() string { c := goodClaims(now); c.Typ = "session"; return mint(t, key, testKID, c) }},
		{"audience without kei-api", func() string {
			c := goodClaims(now)
			c.Audience = jwt.ClaimStrings{"kei-gateway"}
			return mint(t, key, testKID, c)
		}},
		{"expired", func() string {
			c := goodClaims(now)
			c.ExpiresAt = jwt.NewNumericDate(now.Add(-time.Hour))
			return mint(t, key, testKID, c)
		}},
		{"wrong organization", func() string { c := goodClaims(now); c.OrgID = "org_other"; return mint(t, key, testKID, c) }},
		{"wrong issuer", func() string {
			c := goodClaims(now)
			c.Issuer = "https://evil.example.com"
			return mint(t, key, testKID, c)
		}},
		{"unknown kid", func() string { return mint(t, key, "kid-unknown", goodClaims(now)) }},
		{"signed by another key", func() string { return mint(t, other, testKID, goodClaims(now)) }},
		{"HS256 instead of ES256", func() string {
			tok := jwt.NewWithClaims(jwt.SigningMethodHS256, goodClaims(now))
			tok.Header["kid"] = testKID
			raw, err := tok.SignedString([]byte("shared-secret"))
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}},
		{"missing expiry", func() string {
			c := goodClaims(now)
			c.ExpiresAt = nil
			return mint(t, key, testKID, c)
		}},
		{"not a token", func() string { return "not.a.jwt" }},
	}

	kc := newTestKeychain(t, key, now)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw := tc.raw()
			user, err := kc.Verify(context.Background(), raw)
			if err == nil {
				t.Fatalf("Verify(%s) = %q, nil; want an error", tc.name, user)
			}
			if user != "" {
				t.Fatalf("Verify(%s) returned user %q on error", tc.name, user)
			}
			// The token is a secret and must never appear in an error.
			if raw != "not.a.jwt" && strings.Contains(err.Error(), raw) {
				t.Fatalf("Verify(%s) error leaked the token: %v", tc.name, err)
			}
		})
	}
}

func TestVerifyResolvesOrgLazilyWithOrgIDFunc(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	org := "org_unset"
	kc := New(Options{
		ServerURL: "https://catalog.example.com",
		Issuer:    testIssuer,
		OrgIDFunc: func() string { return org }, // resolved at Verify time
		Keys:      fakeKeys{kid: testKID, pub: &key.PublicKey},
		Now:       func() time.Time { return now },
	})
	// Before the installation's org is known, the token's org cannot match.
	if _, err := kc.Verify(context.Background(), mint(t, key, testKID, goodClaims(now))); err == nil {
		t.Fatal("Verify should fail while the installation org is unknown/mismatched")
	}
	// Once resolved to the token's org, it matches.
	org = testOrg
	user, err := kc.Verify(context.Background(), mint(t, key, testKID, goodClaims(now)))
	if err != nil || user != "user_42" {
		t.Fatalf("Verify after org resolves = %q, %v; want user_42, nil", user, err)
	}
}

func TestVerifyWithoutOrgIDSkipsTheOrgCheck(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	kc := New(Options{
		ServerURL: "https://catalog.example.com",
		Issuer:    testIssuer,
		// OrgID left empty
		Keys: fakeKeys{kid: testKID, pub: &key.PublicKey},
		Now:  func() time.Time { return now },
	})
	c := goodClaims(now)
	c.OrgID = "any_org"
	user, err := kc.Verify(context.Background(), mint(t, key, testKID, c))
	if err != nil || user != "user_42" {
		t.Fatalf("Verify without OrgID = %q, %v; want user_42, nil", user, err)
	}
}
