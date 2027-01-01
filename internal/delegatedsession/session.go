// Package delegatedsession implements the receiver-local lifecycle boundary for
// delegated sessions. It deliberately has no wire or default proof verifier.
package delegatedsession

import (
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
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
	ProofID           string
	DelegationID      string
	HumanSubject      string
	WorkspaceID       string
	ReceiverAgent     string
	ReceiverInstall   string
	AuthorityDeadline time.Time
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
// must enforce the authority deadline and required activation ordering inside
// the authoritative operation, provide cross-process single-winner semantics,
// and report uncertainty as an error. Open's local preflight is not sufficient;
// local mutexes are not a substitute.
type Activation interface {
	ClaimReceiver(context.Context, Claims, [sha256.Size]byte) error
}

type StatusResult struct {
	Active     bool
	ValidUntil time.Time // authoritative freshness deadline, not a revocation SLA
}

// Authority must bind every status request to the independently authenticated
// receiver and the one session secret used for initial activation. Implementors
// must not retain or log sessionSecret, and must clear their parameter copy
// after the request. The secret is a bearer value and must
// travel only through the authenticated protected runtime-to-issuer channel.
type Authority interface {
	ReceiverStatus(context.Context, Claims, [32]byte) (StatusResult, error)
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
	random     io.Reader // defaults to crypto/rand.Reader; package-private test seam
	Now        func() time.Time
}

type Manager struct{ opts Options }

// New is default-off. Missing trust interfaces are intentionally not replaced
// by local or caller-provided evidence.
func New(opts Options) *Manager {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.random == nil {
		opts.random = cryptorand.Reader
	}
	return &Manager{opts: opts}
}

type Session struct {
	mu               sync.Mutex
	activationSecret [32]byte // private, generated once, never serialized or returned
	manager          *Manager
	claims           Claims
	leaseEnd         time.Time
	statusGeneration uint64
	closed           bool
	closedCh         chan struct{}
	checking         bool
	checkDone        chan struct{}
	secret           []byte
	credentialSet    bool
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
	var activationSecret [32]byte
	if _, err := io.ReadFull(m.opts.random, activationSecret[:]); err != nil {
		clearBytes(activationSecret[:])
		return nil, ErrUnavailable
	}
	defer clearBytes(activationSecret[:])
	activationDigest := sha256.Sum256(activationSecret[:])
	defer clearBytes(activationDigest[:])

	claims, err := m.opts.Verifier.VerifyReceiverProof(ctx, append([]byte(nil), proof...))
	if err != nil || !validClaims(claims, m.opts.Now()) {
		return nil, ErrInvalidProof
	}
	receiver, err := m.opts.Receiver.LocalReceiver(ctx)
	if err != nil || !validReceiver(receiver) || !matchesReceiver(claims, receiver) {
		return nil, ErrInvalidProof
	}
	// Avoid spending activation for a proof that expired while the independently
	// established receiver identity was being resolved. The activation authority
	// must still recheck deadline and ordering atomically; uncertain claims fail closed.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !m.opts.Now().Before(claims.AuthorityDeadline) {
		return nil, ErrExpired
	}
	if err := m.opts.Activation.ClaimReceiver(ctx, claims, activationDigest); err != nil {
		return nil, ErrUnavailable
	}
	// Activation may have committed even if cancellation raced with a
	// cancellation-ignoring adapter. Never retry the claim or publish a session.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	statusSecret := activationSecret
	statusRequestedAt := m.opts.Now()
	status, err := m.opts.Authority.ReceiverStatus(ctx, claims, statusSecret)
	clearBytes(statusSecret[:])
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, ctxErr
	}
	if err != nil || !status.Active {
		return nil, ErrUnavailable
	}
	leaseEnd, ok := clampLease(statusRequestedAt, m.opts.Now(), claims.AuthorityDeadline, status.ValidUntil)
	if !ok {
		return nil, ErrExpired
	}
	s := &Session{
		manager: m, claims: claims, leaseEnd: leaseEnd, statusGeneration: 1,
		closedCh: make(chan struct{}), activationSecret: activationSecret,
	}
	return s, nil
}

func validClaims(c Claims, now time.Time) bool {
	return c.ProofID != "" && c.DelegationID != "" && c.HumanSubject != "" &&
		c.WorkspaceID != "" && c.ReceiverAgent != "" && c.ReceiverInstall != "" && !c.AuthorityDeadline.IsZero() && now.Before(c.AuthorityDeadline)
}

func validReceiver(r ReceiverIdentity) bool {
	return r.WorkspaceID != "" && r.AgentID != "" && r.InstallID != ""
}

func matchesReceiver(c Claims, r ReceiverIdentity) bool {
	return c.WorkspaceID == r.WorkspaceID && c.ReceiverAgent == r.AgentID && c.ReceiverInstall == r.InstallID
}

// clampLease anchors the local status-cache cap to request start so adapter
// latency cannot extend the time since the last authoritative observation.
func clampLease(statusRequestedAt, now, authorityDeadline, statusDeadline time.Time) (time.Time, bool) {
	end := statusRequestedAt.Add(MaxStatusLease)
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
	if err := ctx.Err(); err != nil {
		return err
	}
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return ErrClosed
		}
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		if !s.checking {
			break
		}
		checkDone := s.checkDone
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-s.closedCh:
			return ErrClosed
		case <-checkDone:
		}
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
	checkDone := make(chan struct{})
	s.checkDone = checkDone
	claims := s.claims
	statusSecret := s.activationSecret
	s.mu.Unlock()
	defer clearBytes(statusSecret[:])
	statusRequestedAt := s.manager.opts.Now()
	status, err := s.manager.opts.Authority.ReceiverStatus(ctx, claims, statusSecret)
	now = s.manager.opts.Now()
	s.mu.Lock()
	s.checking = false
	s.checkDone = nil
	close(checkDone)
	defer s.mu.Unlock()
	if s.closed {
		return ErrClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err != nil || !status.Active {
		s.retireLocked()
		return ErrUnavailable
	}
	leaseEnd, ok := clampLease(statusRequestedAt, now, claims.AuthorityDeadline, status.ValidUntil)
	if !ok {
		s.retireLocked()
		return ErrExpired
	}
	s.leaseEnd = leaseEnd
	s.statusGeneration++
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
// crosses a lease deadline or status refresh, it reevaluates under the new status
// generation. Admission linearizes under mu: retirement before it denies;
// already-admitted callbacks may finish, and retirement does not wait for them.
// Copies and external effects cannot be recalled.
func (s *Session) WithCredential(ctx context.Context, action string, use func([]byte) error) error {
	if action == "" || use == nil {
		return ErrUnavailable
	}
	for {
		if err := s.Check(ctx); err != nil {
			return err
		}
		claims, generation, err := s.provenanceForPolicy()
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
		if err := ctx.Err(); err != nil {
			s.mu.Unlock()
			return err
		}
		if s.statusGeneration != generation {
			s.mu.Unlock()
			continue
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
		copyOfCredential := append([]byte(nil), s.secret...) // admission linearizes while mu is held
		s.mu.Unlock()
		defer func() {
			for i := range copyOfCredential {
				copyOfCredential[i] = 0
			}
		}()
		return use(copyOfCredential)
	}
}

func (s *Session) provenanceForPolicy() (Claims, uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return Claims{}, 0, ErrClosed
	}
	return s.claims, s.statusGeneration, nil
}

// Retire permanently closes the local session and overwrites its retained
// credential bytes without waiting for status checks or admitted callbacks.
// Calls admitted before closure may finish with their private credential copy;
// that copy is overwritten when the callback returns. This makes no secure-
// erasure or in-flight-provider-effect guarantee.
func (s *Session) Retire() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.retireLocked()
	s.mu.Unlock()
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func (s *Session) retireLocked() {
	if !s.closed {
		s.closed = true
		if s.closedCh != nil {
			close(s.closedCh)
		}
	}
	clearBytes(s.activationSecret[:])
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
