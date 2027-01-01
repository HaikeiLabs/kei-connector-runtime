package delegatedsession

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type testVerifier struct {
	claims Claims
	err    error
}

func (v testVerifier) VerifyReceiverProof(context.Context, []byte) (Claims, error) {
	return v.claims, v.err
}

type testReceiver struct {
	identity ReceiverIdentity
	err      error
	gate     <-chan struct{}
	entered  chan<- struct{}
}

func (r testReceiver) LocalReceiver(context.Context) (ReceiverIdentity, error) {
	if r.entered != nil {
		r.entered <- struct{}{}
	}
	if r.gate != nil {
		<-r.gate
	}
	return r.identity, r.err
}

type testActivation struct {
	mu      sync.Mutex
	calls   int
	err     error
	cancel  context.CancelFunc
	digests [][sha256.Size]byte
}

func (a *testActivation) ClaimReceiver(_ context.Context, _ Claims, digest [sha256.Size]byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	a.digests = append(a.digests, digest)
	if a.cancel != nil {
		a.cancel()
	}
	return a.err
}

type testAuthority struct {
	mu      sync.Mutex
	result  StatusResult
	err     error
	calls   int
	cancel  context.CancelFunc
	secrets [][]byte
}

func (a *testAuthority) ReceiverStatus(_ context.Context, _ Claims, secret [sha256.Size]byte) (StatusResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	a.secrets = append(a.secrets, append([]byte(nil), secret[:]...))
	if a.cancel != nil {
		a.cancel()
	}
	return a.result, a.err
}

type gatedAuthority struct {
	entered chan<- struct{}
	release <-chan struct{}
	result  StatusResult
	err     error
}

type observedContext struct {
	context.Context
	doneCalled chan struct{}
	once       sync.Once
}

func (c *observedContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.doneCalled) })
	return c.Context.Done()
}

func startObservedCheck(s *Session, ctx context.Context) (<-chan struct{}, <-chan error) {
	observed := &observedContext{Context: ctx, doneCalled: make(chan struct{})}
	result := make(chan error, 1)
	go func() { result <- s.Check(observed) }()
	return observed.doneCalled, result
}

func (a gatedAuthority) ReceiverStatus(context.Context, Claims, [sha256.Size]byte) (StatusResult, error) {
	a.entered <- struct{}{}
	<-a.release
	return a.result, a.err
}

type testPolicy struct {
	mu      sync.Mutex
	err     error
	calls   int
	gate    chan struct{}
	entered chan struct{}
}

func (p *testPolicy) AuthorizeDelegated(context.Context, Claims, string) error {
	p.mu.Lock()
	p.calls++
	gate, entered, err := p.gate, p.entered, p.err
	p.gate = nil
	p.mu.Unlock()
	if gate != nil {
		close(entered)
		<-gate
	}
	return err
}
func (p *testPolicy) setError(err error) { p.mu.Lock(); p.err = err; p.mu.Unlock() }
func (p *testPolicy) callCount() int     { p.mu.Lock(); defer p.mu.Unlock(); return p.calls }

func setup(t *testing.T) (*Manager, *testActivation, *testAuthority, *testPolicy, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(20 * time.Minute)
	claims := Claims{
		ProofID: "proof", DelegationID: "root-delegation",
		HumanSubject: "user", WorkspaceID: "workspace", ReceiverAgent: "agent-b",
		ReceiverInstall: "install-b", AuthorityDeadline: deadline,
	}
	activation := &testActivation{}
	authority := &testAuthority{result: StatusResult{Active: true, ValidUntil: now.Add(30 * time.Minute)}}
	policy := &testPolicy{}
	manager := New(Options{
		Enabled: true, Verifier: testVerifier{claims: claims}, Activation: activation,
		Authority: authority, Policy: policy,
		Receiver: testReceiver{identity: ReceiverIdentity{WorkspaceID: "workspace", AgentID: "agent-b", InstallID: "install-b"}},
		Now:      func() time.Time { return now },
	})
	return manager, activation, authority, policy, &now
}

func TestOpenIsDefaultOffAndMissingTrustInterfacesDeny(t *testing.T) {
	if _, err := New(Options{}).Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled Open error = %v", err)
	}
	if _, err := New(Options{Enabled: true}).Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unwired Open error = %v", err)
	}
}

func TestOpenGeneratesPerSessionSecretAndClaimsOnlyItsDigest(t *testing.T) {
	manager, activation, authority, _, now := setup(t)
	secret := bytes.Repeat([]byte{0x5a}, 32)
	manager.opts.random = bytes.NewReader(secret)

	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s.activationSecret[:], secret) {
		t.Fatal("session does not own the generated activation secret")
	}
	if len(activation.digests) != 1 || activation.digests[0] != sha256.Sum256(secret) {
		t.Fatal("activation did not receive the SHA-256 digest of the generated secret")
	}
	if len(authority.secrets) != 1 || !bytes.Equal(authority.secrets[0], secret) {
		t.Fatal("initial status did not receive the session secret")
	}
	*now = now.Add(MaxStatusLease)
	if err := s.Check(context.Background()); err != nil {
		t.Fatalf("status refresh: %v", err)
	}
	if len(authority.secrets) != 2 || !bytes.Equal(authority.secrets[1], secret) {
		t.Fatal("status refresh did not receive the same session secret")
	}
	serialized, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, secret) || bytes.Contains(serialized, activation.digests[0][:]) {
		t.Fatal("session serialization exposed activation secret material")
	}
	s.Retire()
	if !bytes.Equal(s.activationSecret[:], make([]byte, len(s.activationSecret))) {
		t.Fatal("retirement did not clear the session-owned activation secret")
	}
}

func TestOpenFailsClosedWhenSessionSecretEntropyFails(t *testing.T) {
	manager, activation, authority, _, _ := setup(t)
	manager.opts.random = bytes.NewReader([]byte{1, 2, 3})

	if s, err := manager.Open(context.Background(), []byte("opaque")); s != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Open with incomplete entropy = (%v, %v), want (nil, ErrUnavailable)", s, err)
	}
	if activation.calls != 0 || authority.calls != 0 {
		t.Fatalf("entropy failure reached activation/status: %d/%d", activation.calls, authority.calls)
	}
}

func TestOpenRequiresVerifierScopeToMatchIndependentReceiver(t *testing.T) {
	manager, activation, authority, _, _ := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := s.VerifiedProvenance()
	if err != nil || provenance.WorkspaceID != "workspace" || provenance.DelegationID != "root-delegation" {
		t.Fatalf("provenance=%+v err=%v", provenance, err)
	}
	if activation.calls != 1 || authority.calls != 1 {
		t.Fatalf("activation/status calls = %d/%d", activation.calls, authority.calls)
	}

	for name, mutate := range map[string]func(*Manager){
		"mismatched workspace": func(m *Manager) {
			m.opts.Receiver = testReceiver{identity: ReceiverIdentity{WorkspaceID: "other", AgentID: "agent-b", InstallID: "install-b"}}
		},
		"mismatched agent": func(m *Manager) {
			m.opts.Receiver = testReceiver{identity: ReceiverIdentity{WorkspaceID: "workspace", AgentID: "other", InstallID: "install-b"}}
		},
		"mismatched install": func(m *Manager) {
			m.opts.Receiver = testReceiver{identity: ReceiverIdentity{WorkspaceID: "workspace", AgentID: "agent-b", InstallID: "other"}}
		},
		"missing local install": func(m *Manager) {
			m.opts.Receiver = testReceiver{identity: ReceiverIdentity{WorkspaceID: "workspace", AgentID: "agent-b"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, _, _, _, _ := setup(t)
			mutate(m)
			if _, err := m.Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrInvalidProof) {
				t.Fatalf("Open error = %v", err)
			}
		})
	}
}

func TestOpenRechecksAuthorityDeadlineAfterReceiverLookup(t *testing.T) {
	manager, activation, _, _, now := setup(t)
	claims := manager.opts.Verifier.(testVerifier).claims
	release, entered := make(chan struct{}), make(chan struct{}, 1)
	manager.opts.Receiver = testReceiver{
		identity: ReceiverIdentity{WorkspaceID: claims.WorkspaceID, AgentID: claims.ReceiverAgent, InstallID: claims.ReceiverInstall},
		gate:     release, entered: entered,
	}
	opened := make(chan error, 1)
	go func() {
		_, err := manager.Open(context.Background(), []byte("opaque"))
		opened <- err
	}()
	<-entered
	*now = claims.AuthorityDeadline
	close(release)
	if err := <-opened; !errors.Is(err, ErrExpired) {
		t.Fatalf("Open after receiver lookup crossed authority deadline = %v", err)
	}
	if activation.calls != 0 {
		t.Fatalf("activation calls=%d, want no claim after local deadline", activation.calls)
	}
}

func TestOpenDoesNotPublishAfterCancellationIgnoringActivationOrStatus(t *testing.T) {
	for _, phase := range []string{"activation", "status"} {
		t.Run(phase, func(t *testing.T) {
			manager, activation, authority, _, _ := setup(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if phase == "activation" {
				activation.cancel = cancel
			} else {
				authority.cancel = cancel
			}

			s, err := manager.Open(ctx, []byte("opaque"))
			if s != nil {
				t.Fatal("Open published a session after cancellation")
			}
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Open error = %v, want context.Canceled", err)
			}
			if activation.calls != 1 {
				t.Fatalf("activation calls=%d, want exactly one claim", activation.calls)
			}
			wantStatusCalls := 0
			if phase == "status" {
				wantStatusCalls = 1
			}
			if authority.calls != wantStatusCalls {
				t.Fatalf("status calls=%d, want %d", authority.calls, wantStatusCalls)
			}
		})
	}
}

func TestOpenFailsClosedOnActivationAndVerifierErrors(t *testing.T) {
	manager, activation, _, _, _ := setup(t)
	activation.err = errors.New("uncertain activation")
	if _, err := manager.Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("uncertain activation error = %v", err)
	}
	manager, _, _, _, _ = setup(t)
	manager.opts.Verifier = testVerifier{err: errors.New("invalid proof")}
	if _, err := manager.Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("verifier error = %v", err)
	}
}

func TestStatusLeaseClampsToAuthorityAndNeverRevives(t *testing.T) {
	manager, _, authority, _, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	provenance, err := s.VerifiedProvenance()
	if err != nil || provenance.HumanSubject != "user" || provenance.ReceiverInstall != "install-b" {
		t.Fatalf("provenance=%+v err=%v", provenance, err)
	}
	*now = provenance.AuthorityDeadline.Add(-time.Second)
	authority.result = StatusResult{Active: true, ValidUntil: now.Add(30 * time.Minute)}
	if err := s.Check(context.Background()); err != nil {
		t.Fatalf("status refresh before inherited deadline: %v", err)
	}
	*now = provenance.AuthorityDeadline
	if err := s.Check(context.Background()); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired check = %v", err)
	}
	if err := s.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed session revived: %v", err)
	}
}

func TestInitialStatusLeaseStartsAtRequestTimeNotResponseTime(t *testing.T) {
	manager, _, _, _, now := setup(t)
	requestStartedAt := *now
	entered, release := make(chan struct{}, 1), make(chan struct{})
	manager.opts.Authority = gatedAuthority{
		entered: entered,
		release: release,
		result:  StatusResult{Active: true, ValidUntil: requestStartedAt.Add(30 * time.Minute)},
	}
	opened := make(chan struct {
		s   *Session
		err error
	}, 1)
	go func() {
		s, err := manager.Open(context.Background(), []byte("opaque"))
		opened <- struct {
			s   *Session
			err error
		}{s: s, err: err}
	}()
	<-entered
	*now = requestStartedAt.Add(4 * time.Minute)
	close(release)
	result := <-opened
	if result.err != nil {
		t.Fatalf("Open after delayed status: %v", result.err)
	}
	wantLeaseEnd := requestStartedAt.Add(MaxStatusLease)
	result.s.mu.Lock()
	gotLeaseEnd := result.s.leaseEnd
	result.s.mu.Unlock()
	if !gotLeaseEnd.Equal(wantLeaseEnd) {
		t.Fatalf("initial lease end = %s, want request-start cap %s", gotLeaseEnd, wantLeaseEnd)
	}

	refreshed := &testAuthority{result: StatusResult{Active: true, ValidUntil: requestStartedAt.Add(30 * time.Minute)}}
	manager.opts.Authority = refreshed
	*now = wantLeaseEnd
	if err := result.s.Check(context.Background()); err != nil {
		t.Fatalf("check at request-start cap: %v", err)
	}
	if refreshed.calls != 1 {
		t.Fatalf("status calls at initial request-start cap = %d, want 1", refreshed.calls)
	}
}

func TestInitialStatusArrivingAfterRequestLeaseCapIsRejected(t *testing.T) {
	manager, _, _, _, now := setup(t)
	requestStartedAt := *now
	entered, release := make(chan struct{}, 1), make(chan struct{})
	manager.opts.Authority = gatedAuthority{
		entered: entered,
		release: release,
		result:  StatusResult{Active: true, ValidUntil: requestStartedAt.Add(30 * time.Minute)},
	}
	opened := make(chan error, 1)
	go func() {
		_, err := manager.Open(context.Background(), []byte("opaque"))
		opened <- err
	}()
	<-entered
	*now = requestStartedAt.Add(MaxStatusLease + time.Nanosecond)
	close(release)
	if err := <-opened; !errors.Is(err, ErrExpired) {
		t.Fatalf("Open after lease cap = %v, want ErrExpired", err)
	}
}

func TestStatusRefreshArrivingAfterRequestLeaseCapRetiresSession(t *testing.T) {
	manager, _, _, _, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	initialStartedAt := *now
	*now = initialStartedAt.Add(MaxStatusLease)
	refreshStartedAt := *now
	entered, release := make(chan struct{}, 1), make(chan struct{})
	manager.opts.Authority = gatedAuthority{
		entered: entered,
		release: release,
		result:  StatusResult{Active: true, ValidUntil: refreshStartedAt.Add(30 * time.Minute)},
	}
	checked := make(chan error, 1)
	go func() { checked <- s.Check(context.Background()) }()
	<-entered
	*now = refreshStartedAt.Add(MaxStatusLease + time.Nanosecond)
	close(release)
	if err := <-checked; !errors.Is(err, ErrExpired) {
		t.Fatalf("late refresh = %v, want ErrExpired", err)
	}
	if err := s.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("session after late refresh = %v, want ErrClosed", err)
	}
}

func TestRetireZeroValueSessionIsSafeAndIdempotent(t *testing.T) {
	s := &Session{}
	s.Retire()
	s.Retire()
	if _, err := s.VerifiedProvenance(); !errors.Is(err, ErrClosed) {
		t.Fatalf("zero-value session after retirement = %v, want ErrClosed", err)
	}
}

func TestCheckWaiterCancellationDoesNotCancelStalledRefresh(t *testing.T) {
	manager, _, _, _, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(MaxStatusLease)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	manager.opts.Authority = gatedAuthority{
		entered: entered,
		release: release,
		result:  StatusResult{Active: true, ValidUntil: now.Add(MaxStatusLease)},
	}
	refreshResult := make(chan error, 1)
	go func() { refreshResult <- s.Check(context.Background()) }()
	<-entered

	const waiterCount = 2
	cancels := make([]context.CancelFunc, waiterCount)
	waiters := make([]<-chan error, waiterCount)
	for i := range waiters {
		ctx, cancel := context.WithCancel(context.Background())
		cancels[i] = cancel
		enteredWait, result := startObservedCheck(s, ctx)
		waiters[i] = result
		<-enteredWait // Each waiter reached the refresh wait select.
	}
	for _, cancel := range cancels {
		cancel()
	}
	for _, waiterResult := range waiters {
		select {
		case err := <-waiterResult:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("waiting Check = %v, want context.Canceled", err)
			}
		case <-time.After(time.Second):
			t.Fatal("canceled waiter remained blocked behind stalled authority")
		}
	}
	select {
	case err := <-refreshResult:
		t.Fatalf("waiter cancellation canceled the owner's refresh: %v", err)
	default:
	}
	close(release)
	if err := <-refreshResult; err != nil {
		t.Fatalf("owner refresh after release: %v", err)
	}
}

func TestRetireWakesCheckWaiterBehindStalledRefresh(t *testing.T) {
	manager, _, _, _, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	*now = now.Add(MaxStatusLease)
	entered, release := make(chan struct{}, 1), make(chan struct{})
	manager.opts.Authority = gatedAuthority{
		entered: entered,
		release: release,
		result:  StatusResult{Active: true, ValidUntil: now.Add(MaxStatusLease)},
	}
	refreshResult := make(chan error, 1)
	go func() { refreshResult <- s.Check(context.Background()) }()
	<-entered

	const waiterCount = 2
	waiters := make([]<-chan error, waiterCount)
	for i := range waiters {
		enteredWait, result := startObservedCheck(s, context.Background())
		waiters[i] = result
		<-enteredWait // Each waiter reached the refresh wait select.
	}
	s.Retire()
	for _, waiterResult := range waiters {
		select {
		case err := <-waiterResult:
			if !errors.Is(err, ErrClosed) {
				t.Fatalf("waiting Check after retirement = %v, want ErrClosed", err)
			}
		case <-time.After(time.Second):
			t.Fatal("retirement did not wake waiting Check")
		}
	}
	close(release)
	if err := <-refreshResult; !errors.Is(err, ErrClosed) {
		t.Fatalf("owner refresh after retirement = %v, want ErrClosed", err)
	}
}

func TestCheckRejectsCanceledContextWithCachedLease(t *testing.T) {
	manager, _, _, _, _ := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("Check with valid cached lease and canceled context = %v, want context.Canceled", err)
	}
}

func TestCanceledStatusRefreshDoesNotRenewExpiredLease(t *testing.T) {
	manager, _, authority, _, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	priorLease, priorGeneration := s.leaseEnd, s.statusGeneration
	s.mu.Unlock()
	*now = now.Add(MaxStatusLease)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	authority.cancel = cancel // Simulate an adapter that returns success after cancellation.
	if err := s.Check(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled status refresh = %v, want context.Canceled", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.leaseEnd.Equal(priorLease) || s.statusGeneration != priorGeneration {
		t.Fatalf("canceled status changed lease/generation: lease=%s generation=%d; want %s/%d", s.leaseEnd, s.statusGeneration, priorLease, priorGeneration)
	}
}

func TestStatusUnavailableOrInactiveRetiresCredentialScope(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		inactive, unavailable bool
	}{{"inactive", true, false}, {"unavailable", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, authority, _, now := setup(t)
			s, err := manager.Open(context.Background(), []byte("opaque"))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.PublishCredential([]byte("secret")); err != nil {
				t.Fatal(err)
			}
			*now = now.Add(MaxStatusLease)
			if tc.inactive {
				authority.result.Active = false
			}
			if tc.unavailable {
				authority.err = errors.New("offline")
			}
			if err := s.WithCredential(context.Background(), "connector.read", func([]byte) error { t.Fatal("callback ran without active status"); return nil }); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("use error = %v", err)
			}
			if err := s.PublishCredential([]byte("replacement")); !errors.Is(err, ErrClosed) {
				t.Fatalf("retired scope accepted replacement: %v", err)
			}
		})
	}
}

func TestEveryCredentialUseRequiresIndependentLocalPolicy(t *testing.T) {
	manager, _, _, policy, _ := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	policy.setError(errors.New("local PDP denied"))
	called := false
	if err := s.WithCredential(context.Background(), "connector.read", func([]byte) error { called = true; return nil }); err == nil {
		t.Fatal("denied local policy allowed credential use")
	}
	if called || policy.callCount() != 1 {
		t.Fatalf("callback=%t policy calls=%d", called, policy.callCount())
	}
}

func TestPolicyDelayPastLeaseRevalidatesBeforeActionAdmission(t *testing.T) {
	manager, _, authority, policy, now := setup(t)
	release, entered := make(chan struct{}), make(chan struct{})
	policy.gate, policy.entered = release, entered
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	used := make(chan error, 1)
	go func() {
		used <- s.WithCredential(context.Background(), "connector.read", func([]byte) error { return nil })
	}()
	<-policy.entered
	*now = now.Add(MaxStatusLease)
	close(release)
	if err := <-used; err != nil {
		t.Fatalf("action after successful revalidation: %v", err)
	}
	if authority.calls != 2 || policy.callCount() != 2 {
		t.Fatalf("status calls=%d policy calls=%d", authority.calls, policy.callCount())
	}
}

func TestConcurrentStatusRefreshRequiresPolicyReevaluation(t *testing.T) {
	manager, _, _, policy, now := setup(t)
	release, entered := make(chan struct{}), make(chan struct{})
	policy.gate, policy.entered = release, entered
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	called := make(chan struct{}, 1)
	used := make(chan error, 1)
	go func() {
		used <- s.WithCredential(context.Background(), "connector.read", func([]byte) error {
			called <- struct{}{}
			return nil
		})
	}()
	<-policy.entered

	*now = now.Add(MaxStatusLease)
	refreshed := make(chan error, 1)
	go func() { refreshed <- s.Check(context.Background()) }()
	if err := <-refreshed; err != nil {
		t.Fatalf("concurrent status refresh: %v", err)
	}
	policy.setError(errors.New("new status epoch denied"))
	close(release)
	if err := <-used; err == nil || err.Error() != "new status epoch denied" {
		t.Fatalf("use result = %v, want fresh policy denial", err)
	}
	if policy.callCount() != 2 {
		t.Fatalf("policy calls=%d, want stale result discarded and policy rerun", policy.callCount())
	}
	select {
	case <-called:
		t.Fatal("callback ran under policy result from prior status generation")
	default:
	}
}

func TestCanceledContextAfterPolicyPreventsActionAdmission(t *testing.T) {
	manager, _, _, policy, _ := setup(t)
	release, entered := make(chan struct{}), make(chan struct{})
	policy.gate, policy.entered = release, entered
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	called := make(chan struct{}, 1)
	used := make(chan error, 1)
	go func() {
		used <- s.WithCredential(ctx, "connector.read", func([]byte) error {
			called <- struct{}{}
			return nil
		})
	}()
	<-policy.entered
	cancel() // The policy fake ignores cancellation while blocked.
	close(release)
	if err := <-used; !errors.Is(err, context.Canceled) {
		t.Fatalf("use result = %v, want context.Canceled", err)
	}
	select {
	case <-called:
		t.Fatal("callback ran after context cancellation")
	default:
	}
}

func TestPolicyDelayPastAuthorityDeadlineDeniesBeforeAction(t *testing.T) {
	manager, _, authority, policy, now := setup(t)
	release, entered := make(chan struct{}), make(chan struct{})
	policy.gate, policy.entered = release, entered
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	called := make(chan bool, 1)
	used := make(chan error, 1)
	go func() {
		used <- s.WithCredential(context.Background(), "connector.read", func([]byte) error { called <- true; return nil })
	}()
	<-policy.entered
	provenance, _ := s.VerifiedProvenance()
	*now = provenance.AuthorityDeadline
	close(release)
	if err := <-used; !errors.Is(err, ErrExpired) {
		t.Fatalf("action admission error = %v", err)
	}
	select {
	case <-called:
		t.Fatal("expired action callback ran")
	default:
	}
	if authority.calls != 1 {
		t.Fatalf("authority calls=%d, did not expect lease refresh past authority expiry", authority.calls)
	}
}

func TestRetirementDuringBlockedPolicyPreventsActionAdmission(t *testing.T) {
	manager, _, _, policy, _ := setup(t)
	release, entered := make(chan struct{}), make(chan struct{})
	policy.gate, policy.entered = release, entered
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	used := make(chan error, 1)
	called := make(chan struct{}, 1)
	go func() {
		used <- s.WithCredential(context.Background(), "connector.read", func([]byte) error { called <- struct{}{}; return nil })
	}()
	<-policy.entered
	retired := make(chan struct{})
	go func() { s.Retire(); close(retired) }()
	<-retired
	close(release)
	if err := <-used; !errors.Is(err, ErrClosed) {
		t.Fatalf("action admission error = %v", err)
	}
	select {
	case <-called:
		t.Fatal("callback ran after retirement won admission race")
	default:
	}
}

func TestCredentialRetirementDoesNotWaitForAdmittedUseAndIsSessionScoped(t *testing.T) {
	manager, _, _, _, _ := setup(t)
	first, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	credential := []byte("one-session")
	if err := first.PublishCredential(credential); err != nil {
		t.Fatal(err)
	}
	credential[0] = 'X'
	if err := second.PublishCredential([]byte("other-session")); err != nil {
		t.Fatal(err)
	}
	entered, release, retired, used := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		_ = first.WithCredential(context.Background(), "connector.read", func(got []byte) error {
			if string(got) != "one-session" {
				t.Errorf("credential alias leaked: %q", got)
			}
			close(entered)
			<-release
			close(used)
			return nil
		})
	}()
	<-entered
	go func() { first.Retire(); close(retired) }()
	select {
	case <-retired:
	case <-time.After(time.Second):
		t.Fatal("retirement blocked on an admitted use")
	}
	if err := first.WithCredential(context.Background(), "connector.read", func([]byte) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("new use after retirement = %v, want closed", err)
	}
	close(release)
	<-used
	if err := second.WithCredential(context.Background(), "connector.read", func(got []byte) error {
		if string(got) != "other-session" {
			t.Errorf("unrelated credential = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatalf("unrelated session affected: %v", err)
	}
}

func TestRetireFromCredentialCallbackIsReentrant(t *testing.T) {
	manager, _, _, _, _ := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	used := make(chan error, 1)
	go func() {
		used <- s.WithCredential(context.Background(), "connector.read", func([]byte) error {
			s.Retire()
			return nil
		})
	}()
	select {
	case err := <-used:
		if err != nil {
			t.Fatalf("admitted callback result = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Retire deadlocked when called from its admitted callback")
	}
	if err := s.WithCredential(context.Background(), "connector.read", func([]byte) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("use after reentrant retirement = %v, want closed", err)
	}
}
