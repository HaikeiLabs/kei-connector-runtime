package credrelease

import (
	"context"
	"time"
)

// providerRefreshSkew is how long before its expiry a held token is fetched
// again. The identity service renews a token that expires this soon.
const providerRefreshSkew = 2 * time.Minute

// ProviderCredential is the subject's own token for a built-in provider.
// ExpiresAt is the identity service's RFC 3339 expiry, "" for a token without
// one.
type ProviderCredential struct {
	AccessToken, ExpiresAt string
}

// UseProvider runs fn with the subject's credential for provider when the
// credential is handed out of the daemon, so a provider 401 is never seen
// here. Unlike Use, it checks the expiry: a token that is missing, about to
// expire or has an unreadable expiry is fetched again, and an expired one is
// never passed to fn. A failed request is returned as is and not recorded.
func (s *Store) UseProvider(ctx context.Context, subject, provider string, fn func(ProviderCredential) error) error {
	s.mu.Lock()
	if subject == "" || s.subject != subject || s.subjectToken == "" {
		s.mu.Unlock()
		return &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}
	held, ok := s.providerLocked(provider)
	gen, subjectToken := s.gen, s.subjectToken
	s.mu.Unlock()
	if ok && validUntil(held.ExpiresAt, time.Now().Add(providerRefreshSkew)) {
		return fn(held)
	}

	res, err := s.client.resolve(ctx, subjectToken, []string{provider})
	defer zeroAll(res.tokens)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.gen != gen {
		s.mu.Unlock()
		return &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}
	err = s.replaceLocked(provider, res)
	held, _ = s.providerLocked(provider)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if !validUntil(held.ExpiresAt, time.Now()) {
		return &DeniedError{Provider: provider, Reason: ReasonProviderUnavailable}
	}
	return fn(held)
}

func (s *Store) providerLocked(provider string) (ProviderCredential, bool) {
	token, ok := s.tokens[provider]
	return ProviderCredential{AccessToken: string(token), ExpiresAt: s.expiries[provider]}, ok
}

// validUntil reports whether a token with this expiry is still valid at t. An
// unreadable expiry is not.
func validUntil(expiresAt string, t time.Time) bool {
	if expiresAt == "" {
		return true
	}
	expiry, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && expiry.After(t)
}
