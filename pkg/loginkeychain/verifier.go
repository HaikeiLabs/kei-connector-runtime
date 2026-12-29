package loginkeychain

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/golang-jwt/jwt/v5"
)

// clockSkew is the leeway allowed on exp, matching the identity service.
const clockSkew = 30 // seconds; see jwt.WithLeeway below

// Token-contract constants, matching the identity service (tokensign).
const (
	tokenTypeCLI = "cli"     // the typ claim of a kei login token
	audienceAPI  = "kei-api" // a cli token must carry this audience
)

// ErrUnknownKey reports a token whose signing key id (kid) the identity
// service does not publish.
var ErrUnknownKey = errors.New("unknown signing key id")

// loginClaims is the subset of the login token this runtime checks.
type loginClaims struct {
	jwt.RegisteredClaims
	Typ   string `json:"typ"`
	OrgID string `json:"org_id,omitempty"`
}

// Verify checks a kei login token and returns the signed-in user id (sub). It
// requires an ES256 signature from a published key, the issuer, the cli type,
// the kei-api audience, an unexpired token, and — when OrgID is set — a
// matching organization. Every failure returns an error that never contains
// the token.
func (k *Keychain) Verify(ctx context.Context, token string) (string, error) {
	if k.keys == nil {
		return "", errors.New("verify login token: no signing keys configured")
	}
	claims := &loginClaims{}
	// keyFunc only ever returns an *ecdsa.PublicKey, so ES256 is the only
	// usable method; WithValidMethods rejects HS256 and the rest up front.
	_, err := jwt.ParseWithClaims(token, claims,
		func(t *jwt.Token) (any, error) {
			kid, _ := t.Header["kid"].(string)
			pub, err := k.keys.PublicKey(ctx, kid)
			if err != nil {
				return nil, err
			}
			return pub, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodES256.Alg()}),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(clockSkew*1e9), // nanoseconds
		jwt.WithTimeFunc(k.now),
		jwt.WithIssuer(k.issuer),
	)
	if err != nil {
		return "", fmt.Errorf("verify login token: %w", redactToken(err, token))
	}
	if claims.Typ != tokenTypeCLI {
		return "", fmt.Errorf("verify login token: not a cli login token (typ %q)", claims.Typ)
	}
	if !slices.Contains([]string(claims.Audience), audienceAPI) {
		return "", fmt.Errorf("verify login token: missing audience %q", audienceAPI)
	}
	if expectedOrg, enforce := k.expectedOrg(); enforce {
		if expectedOrg == "" {
			return "", errors.New("verify login token: installation organization not known yet")
		}
		if claims.OrgID != expectedOrg {
			return "", errors.New("verify login token: token is for another organization")
		}
	}
	if claims.Subject == "" {
		return "", errors.New("verify login token: token has no subject")
	}
	return claims.Subject, nil
}

// expectedOrg returns the organization the token's org_id must match and
// whether to enforce it. A configured resolver always enforces (fail closed
// when the org is not known yet); otherwise a non-empty static OrgID enforces.
func (k *Keychain) expectedOrg() (org string, enforce bool) {
	if k.orgIDFunc != nil {
		return k.orgIDFunc(), true
	}
	return k.orgID, k.orgID != ""
}

// redactToken guards against a jwt error that quotes the raw token. The
// library's errors do not today, but a token must never reach a log, so any
// occurrence of the token or one of its segments is stripped.
func redactToken(err error, token string) error {
	if token == "" {
		return err
	}
	msg := err.Error()
	for _, part := range append(strings.Split(token, "."), token) {
		if len(part) >= 8 && strings.Contains(msg, part) {
			return errors.New("token rejected")
		}
	}
	return err
}
