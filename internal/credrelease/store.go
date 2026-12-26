package credrelease

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

// ErrProviderUnauthorized is what a Use callback returns (or wraps) when the
// provider answered 401 with the held credential. It triggers the one
// single-provider re-fetch and one retry the owner allowed for an expiry
// rejection); every other callback error is returned as is.
var ErrProviderUnauthorized = errors.New("credrelease: provider rejected the credential")

// ReasonProviderUnauthorized is the deny reason when the retried call still
// got a provider 401. It is never re-fetched again.
const ReasonProviderUnauthorized = "PROVIDER_UNAUTHORIZED"

// ReasonNoSession is the deny reason when no linked session holds credentials.
const ReasonNoSession = "NO_SESSION"

// DeniedError is a connect/deny decision for one provider: the session has no
// usable credential for it. It never carries credential material.
type DeniedError struct {
	Provider      string
	Reason        string // an identity-service failure reason or one of the Reason* constants
	ReconnectHint string
	ConnectorID   string
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("credrelease: no usable credential for provider %q (%s)", e.Provider, e.Reason)
}

// Connect reports whether the subject can fix the denial by (re)connecting
// the provider, rather than it being an identity or availability failure.
func (e *DeniedError) Connect() bool {
	switch e.Reason {
	case ReasonNotConnected, ReasonReconnectRequired, ReasonMaxLifetimeExceeded, ReasonProviderUnauthorized:
		return true
	}
	return false
}

// resolver is the I11 call the store makes; *Client implements it.
type resolver interface {
	resolve(ctx context.Context, subjectToken string, providers []string) (resolved, error)
	resolveConnector(ctx context.Context, subjectToken, connectorID, resource string) (heldConnectorToken, error)
}

// Store holds one subject's connector credentials in the serve daemon's
// memory. The runtime controls its lifetime (session-scoped or shared across
// chats); Flush zeroes and drops its values. Credentials reach code only
// through Use callbacks.
type Store struct {
	client resolver

	mu           sync.Mutex
	gen          uint64 // bumped by Flush and Load; a stale fetch is discarded
	subject      string // the session subject (user id) the credentials belong to
	subjectToken string
	tokens       map[string][]byte
	expiries     map[string]string // of tokens, "" for none
	failures     map[string]string
	hints        map[string]string
	loadErr      error
	// connectorTokens are per-connector credentials (UseConnector), by
	// connector and resource.
	connectorTokens map[string]heldConnectorToken
}

// NewStore returns an empty store that fetches through client.
func NewStore(client *Client) *Store {
	return &Store{client: client}
}

// NewSession returns a new, empty store using the same I11 client. Callers
// choose whether to scope it to one session or share it for a longer-lived
// subject cache.
func (s *Store) NewSession() *Store {
	return &Store{client: s.client}
}

// Load flushes any held credentials and makes one I11 call for subject
// (the user's id) with subjectToken. On error the store
// stays empty, and every Use denies until the next Load. A Flush during the
// call discards its result.
func (s *Store) Load(ctx context.Context, subject, subjectToken string) error {
	s.mu.Lock()
	s.flushLocked()
	gen := s.gen
	s.mu.Unlock()

	res, err := s.client.resolve(ctx, subjectToken, nil)

	s.mu.Lock()
	defer s.mu.Unlock()
	if gen != s.gen {
		zeroAll(res.tokens)
		return errors.New("credrelease: credential store changed while loading")
	}
	if err != nil {
		s.loadErr = err
		return err
	}
	s.subject, s.subjectToken = subject, subjectToken
	s.tokens, s.expiries, s.failures, s.hints = res.tokens, res.expiries, res.failures, res.hints
	return nil
}

// Flush zeroes and drops every held credential and the subject token.
func (s *Store) Flush() {
	s.mu.Lock()
	s.flushLocked()
	s.mu.Unlock()
}

func (s *Store) flushLocked() {
	s.gen++
	zeroAll(s.tokens)
	for _, held := range s.connectorTokens {
		zero(held.token)
	}
	s.connectorTokens = nil
	s.hints = nil
	s.tokens, s.expiries, s.failures, s.subject, s.subjectToken, s.loadErr = nil, nil, nil, "", "", nil
}

// Use runs fn with the store's credential for provider, if the held
// credentials belong to subject; a caller passes the subject its decision was
// made for, so a session that changed since then denies. The token is a copy
// and fn must not retain or return it. If fn reports ErrProviderUnauthorized,
// Use re-fetches that one provider through I11, retries fn once, and returns
// a *DeniedError if the re-fetch or the retry fails. When the store holds no
// credential for provider and the subject could fix that by connecting, Use
// asks I11 for it once first, so connecting an account during a session takes
// effect on the next call. There is no other fetch.
func (s *Store) Use(ctx context.Context, subject, provider string, fn func(token string) error) error {
	token, gen, err := s.take(subject, provider)
	if err != nil {
		if token, err = s.recheck(ctx, provider, gen, err); err != nil {
			return err
		}
	}
	err = fn(token)
	if !errors.Is(err, ErrProviderUnauthorized) {
		return err
	}
	if token, err = s.refetch(ctx, provider, gen); err != nil {
		return err
	}
	err = fn(token)
	if errors.Is(err, ErrProviderUnauthorized) {
		// The re-fetched credential was rejected too. Drop it so no later
		// use loops through another re-fetch; the session must reconnect.
		s.reject(provider, gen)
		return &DeniedError{Provider: provider, Reason: ReasonProviderUnauthorized}
	}
	return err
}

// recheck asks I11 again for a provider the subject may have connected since
// it was denied. It returns denied unchanged for any other denial, for a
// credential the provider itself rejected, and when I11 cannot answer: an
// outage must not replace a denial the subject can fix.
func (s *Store) recheck(ctx context.Context, provider string, gen uint64, denied error) (string, error) {
	var d *DeniedError
	if !errors.As(denied, &d) || !d.Connect() || d.Reason == ReasonProviderUnauthorized {
		return "", denied
	}
	s.mu.Lock()
	subjectToken := s.subjectToken
	current := s.gen == gen
	s.mu.Unlock()
	if !current {
		return "", &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}

	res, err := s.client.resolve(ctx, subjectToken, []string{provider})
	defer zeroAll(res.tokens)
	if err != nil {
		return "", denied
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return "", &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}
	if err := s.replaceLocked(provider, res); err != nil {
		return "", err
	}
	return string(s.tokens[provider]), nil
}

// reject drops provider's credential after a 401 on the retried call and
// records the denial, unless the session changed since gen.
func (s *Store) reject(provider string, gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return
	}
	if old, ok := s.tokens[provider]; ok {
		zero(old)
		delete(s.tokens, provider)
	}
	if s.failures == nil {
		s.failures = map[string]string{}
	}
	s.failures[provider] = ReasonProviderUnauthorized
	delete(s.hints, provider)
}

func (s *Store) take(subject, provider string) (string, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if subject == "" || (s.subject != subject && s.loadErr == nil) {
		return "", s.gen, &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}
	if b, ok := s.tokens[provider]; ok {
		return string(b), s.gen, nil
	}
	return "", s.gen, s.deniedLocked(provider)
}

func (s *Store) deniedLocked(provider string) error {
	switch {
	case s.loadErr != nil:
		return &DeniedError{Provider: provider, Reason: errorReason(s.loadErr)}
	case s.subjectToken == "":
		return &DeniedError{Provider: provider, Reason: ReasonNoSession}
	case s.failures[provider] != "":
		return &DeniedError{Provider: provider, Reason: s.failures[provider], ReconnectHint: s.hints[provider]}
	}
	return &DeniedError{Provider: provider, Reason: ReasonNotConnected}
}

// refetch makes the single-provider I11 call after a provider 401 and swaps in
// the new credential, unless the session changed since gen.
func (s *Store) refetch(ctx context.Context, provider string, gen uint64) (string, error) {
	s.mu.Lock()
	subjectToken := s.subjectToken
	current := s.gen == gen && subjectToken != ""
	s.mu.Unlock()
	if !current {
		return "", &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}

	res, err := s.client.resolve(ctx, subjectToken, []string{provider})
	defer zeroAll(res.tokens)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen != gen {
		return "", &DeniedError{Provider: provider, Reason: ReasonNoSession}
	}
	if err != nil {
		res.failures = map[string]string{provider: errorReason(err)}
	}
	if err := s.replaceLocked(provider, res); err != nil {
		return "", err
	}
	return string(s.tokens[provider]), nil
}

// replaceLocked drops provider's held credential and holds the one in res, or
// records why there is none.
func (s *Store) replaceLocked(provider string, res resolved) error {
	if old, ok := s.tokens[provider]; ok {
		zero(old)
		delete(s.tokens, provider)
		delete(s.expiries, provider)
	}
	if s.failures == nil {
		s.failures = map[string]string{}
	}
	b, ok := res.tokens[provider]
	if !ok {
		reason := res.failures[provider]
		if reason == "" {
			reason = ReasonNotConnected
		}
		s.failures[provider] = reason
		if s.hints == nil {
			s.hints = map[string]string{}
		}
		s.hints[provider] = res.hints[provider]
		return &DeniedError{Provider: provider, Reason: reason, ReconnectHint: res.hints[provider]}
	}
	s.tokens[provider] = append([]byte(nil), b...)
	s.expiries[provider] = res.expiries[provider]
	delete(s.failures, provider)
	delete(s.hints, provider)
	return nil
}

func errorReason(err error) string {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		return "UNAUTHENTICATED"
	case errors.Is(err, ErrSubjectUnlinked):
		return "SUBJECT_UNLINKED"
	}
	return "UNAVAILABLE"
}

func zeroAll(m map[string][]byte) {
	for _, b := range m {
		zero(b)
	}
}
