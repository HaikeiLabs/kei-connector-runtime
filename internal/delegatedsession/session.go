// Package delegatedsession implements the receiver-local lifecycle boundary for
// delegated sessions. It deliberately has no wire or default proof verifier.
package delegatedsession

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	ErrDisabled     = errors.New("delegated session receiver is disabled")
	ErrUnavailable  = errors.New("delegated session authority is unavailable")
	ErrInvalidProof = errors.New("delegated session proof is invalid")
	ErrInactive     = errors.New("delegated session is inactive")
	ErrExpired      = errors.New("delegated session authority expired")
	ErrClosed       = errors.New("delegated session is closed")
)

const MaxStatusLease = 5 * time.Minute

// Claims can only be returned by a configured Verifier. They are never
// accepted as input to Open, which accepts only opaque proof bytes.
type Claims struct {
	ProofID            string
	DelegationID       string
	ParentDelegationID string
	HumanSubject       string
	WorkspaceID        string
	ReceiverAgent      string
	ReceiverInstall    string
	AuthorityDeadline  time.Time
}

type Verifier interface {
	VerifyReceiverProof(context.Context, []byte) (Claims, error)
}

// ReceiverIdentitySource returns the receiver's independently established
// local scope. It must not derive this identity from proof or request fields.
type ReceiverIdentitySource interface {
	LocalReceiver(context.Context) (ReceiverIdentity, error)
}

type ReceiverIdentity struct {
	WorkspaceID string
	AgentID     string
	InstallID   string
}

// Activation atomically claims the initial receiver activation. Implementors
// must provide cross-process single-winner semantics and report uncertainty as
// an error; local mutexes are not a substitute.
type Activation interface {
	ClaimReceiver(context.Context, Claims) error
}

type StatusResult struct {
	Active     bool
	ValidUntil time.Time // authoritative freshness deadline, not a revocation SLA
}

type Authority interface {
	ReceiverStatus(context.Context, Claims) (StatusResult, error)
}

// LocalPolicy performs an independent receiver-local decision for each action;
// receiver proof and authority status are not policy grants.
type LocalPolicy interface {
	AuthorizeDelegated(context.Context, Claims, string) error
}

type Options struct {
	Enabled    bool
	Verifier   Verifier
	Activation Activation
	Authority  Authority
	Policy     LocalPolicy
	Receiver   ReceiverIdentitySource
	Now        func() time.Time
}

type Manager struct{ opts Options }

// New is default-off. Missing trust interfaces are intentionally not replaced
// by local or caller-provided evidence.
func New(opts Options) *Manager {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Manager{opts: opts}
}

type Session struct {
	mu            sync.Mutex
	cond          *sync.Cond
	manager       *Manager
	claims        Claims
	leaseEnd      time.Time
	closed        bool
	checking      bool
	active        int
	secret        []byte
	credentialSet bool
}

// Open verifies opaque receiver proof, atomically activates it, and obtains an
// initial authoritative status before publishing the local session. It never
// constructs Claims from caller fields. Errors at any boundary deny creation.
func (m *Manager) Open(ctx context.Context, proof []byte) (*Session, error) {
	if m == nil || !m.opts.Enabled {
		return nil, ErrDisabled
	}
	if m.opts.Verifier == nil || m.opts.Activation == nil || m.opts.Authority == nil || m.opts.Policy == nil || m.opts.Receiver == nil || len(proof) == 0 {
		return nil, ErrUnavailable
	}
	claims, err := m.opts.Verifier.VerifyReceiverProof(ctx, append([]byte(nil), proof...))
	if err != nil || !validClaims(claims, m.opts.Now()) {
		return nil, ErrInvalidProof
	}
	receiver, err := m.opts.Receiver.LocalReceiver(ctx)
	if err != nil || !validReceiver(receiver) || !matchesReceiver(claims, receiver) {
		return nil, ErrInvalidProof
	}
	if err := m.opts.Activation.ClaimReceiver(ctx, claims); err != nil {
		return nil, ErrUnavailable
	}
	status, err := m.opts.Authority.ReceiverStatus(ctx, claims)
	if err != nil || !status.Active {
		return nil, ErrUnavailable
	}
	leaseEnd, ok := clampLease(m.opts.Now(), claims.AuthorityDeadline, status.ValidUntil)
	if !ok {
		return nil, ErrExpired
	}
	s := &Session{manager: m, claims: claims, leaseEnd: leaseEnd}
	s.cond = sync.NewCond(&s.mu)
	return s, nil
}

func validClaims(c Claims, now time.Time) bool {
	return c.ProofID != "" && c.DelegationID != "" && c.ParentDelegationID != "" && c.HumanSubject != "" &&
		c.WorkspaceID != "" && c.ReceiverAgent != "" && c.ReceiverInstall != "" && !c.AuthorityDeadline.IsZero() && now.Before(c.AuthorityDeadline)
}

func validReceiver(r ReceiverIdentity) bool {
	return r.WorkspaceID != "" && r.AgentID != "" && r.InstallID != ""
}

func matchesReceiver(c Claims, r ReceiverIdentity) bool {
	return c.WorkspaceID == r.WorkspaceID && c.ReceiverAgent == r.AgentID && c.ReceiverInstall == r.InstallID
}

func clampLease(now, authorityDeadline, statusDeadline time.Time) (time.Time, bool) {
	end := now.Add(MaxStatusLease)
	if authorityDeadline.Before(end) {
		end = authorityDeadline
	}
	if statusDeadline.Before(end) {
		end = statusDeadline
	}
	return end, now.Before(end)
}

// Check revalidates status at lease expiry. A successful status response cannot
// extend the inherited authority deadline. Revocation and errors permanently
// close the session; the five-minute cache is not an end-to-end revocation bound.
func (s *Session) Check(ctx context.Context) error {
	if s == nil || s.manager == nil {
		return ErrClosed
	}
	s.mu.Lock()
	for s.checking {
		s.cond.Wait()
	}
	if s.closed {
		s.mu.Unlock()
		return ErrClosed
	}
	now := s.manager.opts.Now()
	if !now.Before(s.claims.AuthorityDeadline) {
		s.retireLocked()
		s.mu.Unlock()
		return ErrExpired
	}
	if now.Before(s.leaseEnd) {
		s.mu.Unlock()
		return nil
	}
	s.checking = true
	claims := s.claims
	s.mu.Unlock()
	status, err := s.manager.opts.Authority.ReceiverStatus(ctx, claims)
	now = s.manager.opts.Now()
	s.mu.Lock()
	s.checking = false
	defer func() {
		s.cond.Broadcast()
		s.mu.Unlock()
	}()
	if s.closed {
		return ErrClosed
	}
	if err != nil || !status.Active {
		s.retireLocked()
		return ErrUnavailable
	}
	leaseEnd, ok := clampLease(now, claims.AuthorityDeadline, status.ValidUntil)
	if !ok {
		s.retireLocked()
		return ErrExpired
	}
	s.leaseEnd = leaseEnd
	return nil
}

// PublishCredential transfers one credential into this session's isolated
// memory scope. It cannot replace credentials and does not retain caller bytes.
func (s *Session) PublishCredential(credential []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if s.credentialSet {
		return ErrUnavailable
	}
	s.secret = append([]byte(nil), credential...)
	s.credentialSet = true
	return nil
}

// WithCredential evaluates policy before atomic admission. If policy evaluation
// crosses the lease deadline, status is refreshed and policy is evaluated again.
// Admission linearizes under mu: retirement before it denies; retirement after it
// waits for the in-flight callback. Copies and external effects cannot be recalled.
func (s *Session) WithCredential(ctx context.Context, action string, use func([]byte) error) error {
	if action == "" || use == nil {
		return ErrUnavailable
	}
	for {
		if err := s.Check(ctx); err != nil {
			return err
		}
		claims, err := s.provenanceForPolicy()
		if err != nil {
			return err
		}
		if err := s.manager.opts.Policy.AuthorizeDelegated(ctx, claims, action); err != nil {
			return err
		}

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		now := s.manager.opts.Now()
		if !now.Before(s.claims.AuthorityDeadline) {
			s.retireLocked()
			s.mu.Unlock()
			return ErrExpired
		}
		if !now.Before(s.leaseEnd) {
			s.mu.Unlock()
			continue
		}
		if !s.credentialSet {
			s.mu.Unlock()
			return ErrUnavailable
		}
		s.active++ // atomic action-admission point against Retire
		copyOfCredential := append([]byte(nil), s.secret...)
		s.mu.Unlock()
		defer func() {
			for i := range copyOfCredential {
				copyOfCredential[i] = 0
			}
			s.mu.Lock()
			s.active--
			if s.active == 0 {
				s.cond.Broadcast()
			}
			s.mu.Unlock()
		}()
		return use(copyOfCredential)
	}
}

func (s *Session) provenanceForPolicy() (Claims, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Claims{}, ErrClosed
	}
	return s.claims, nil
}

// Retire permanently closes the local session, waits for current callbacks,
// and overwrites the retained credential bytes. It makes no secure-erasure or
// in-flight-provider-effect guarantee.
func (s *Session) Retire() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.retireLocked()
	for s.checking || s.active != 0 {
		s.cond.Wait()
	}
	for i := range s.secret {
		s.secret[i] = 0
	}
	s.secret = nil
	s.mu.Unlock()
}

func (s *Session) retireLocked() {
	s.closed = true
	for i := range s.secret {
		s.secret[i] = 0
	}
	s.secret = nil
}

// VerifiedProvenance returns verifier-authenticated claims already matched to
// the independently established local receiver. It is not a general identity
// assertion beyond those represented bindings, and is unavailable after retirement.
func (s *Session) VerifiedProvenance() (Claims, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Claims{}, ErrClosed
	}
	return s.claims, nil
}
