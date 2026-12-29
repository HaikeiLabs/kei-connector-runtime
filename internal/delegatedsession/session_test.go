package delegatedsession

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type testVerifier struct {
	claims Claims
	err    error
}

func (v testVerifier) VerifyReceiverProof(_ context.Context, _ []byte) (Claims, error) {
	return v.claims, v.err
}

type testActivation struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (a *testActivation) ClaimReceiver(_ context.Context, _ Claims) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	return a.err
}

type testAuthority struct {
	mu     sync.Mutex
	result StatusResult
	err    error
	calls  int
}
type testPolicy struct {
	err   error
	calls int
}

func (p *testPolicy) AuthorizeDelegated(context.Context, Claims, string) error {
	p.calls++
	return p.err
}

func (a *testAuthority) ReceiverStatus(_ context.Context, _ Claims) (StatusResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls++
	return a.result, a.err
}

func setup(t *testing.T) (*Manager, *testActivation, *testAuthority, *time.Time) {
	t.Helper()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	deadline := now.Add(20 * time.Minute)
	claims := Claims{ProofID: "proof", DelegationID: "delegation", HumanSubject: "user", ReceiverAgent: "agent-b", ReceiverInstall: "install-b", AuthorityDeadline: deadline}
	activation := &testActivation{}
	authority := &testAuthority{result: StatusResult{Active: true, ValidUntil: now.Add(30 * time.Minute)}}
	manager := New(Options{Enabled: true, Verifier: testVerifier{claims: claims}, Activation: activation, Authority: authority, Policy: &testPolicy{}, Now: func() time.Time { return now }})
	return manager, activation, authority, &now
}

func TestOpenIsDefaultOffAndMissingTrustInterfacesDeny(t *testing.T) {
	if _, err := New(Options{}).Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrDisabled) {
		t.Fatalf("disabled Open error = %v", err)
	}
	if _, err := New(Options{Enabled: true}).Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unwired Open error = %v", err)
	}
}

func TestOpenClaimsActivationAndStatusBeforePublishingSession(t *testing.T) {
	manager, activation, authority, _ := setup(t)
	if _, err := manager.Open(context.Background(), []byte("opaque")); err != nil {
		t.Fatal(err)
	}
	if activation.calls != 1 || authority.calls != 1 {
		t.Fatalf("activation/status calls = %d/%d", activation.calls, authority.calls)
	}
	activation.err = errors.New("uncertain activation")
	if _, err := manager.Open(context.Background(), []byte("opaque")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("uncertain activation error = %v", err)
	}
}

func TestStatusLeaseClampsToAuthorityAndNeverRevives(t *testing.T) {
	manager, _, authority, now := setup(t)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	identity, err := s.Identity()
	if err != nil || identity.HumanSubject != "user" || identity.ReceiverInstall != "install-b" {
		t.Fatalf("identity=%+v err=%v", identity, err)
	}
	*now = identity.AuthorityDeadline.Add(-time.Second)
	authority.result = StatusResult{Active: true, ValidUntil: now.Add(30 * time.Minute)}
	if err := s.Check(context.Background()); err != nil {
		t.Fatalf("status refresh before inherited deadline: %v", err)
	}
	*now = identity.AuthorityDeadline
	if err := s.Check(context.Background()); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired check = %v", err)
	}
	if err := s.Check(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed session revived: %v", err)
	}
}

func TestStatusUnavailableOrInactiveRetiresCredentialScope(t *testing.T) {
	for _, tc := range []struct {
		name        string
		inactive    bool
		unavailable bool
	}{{"inactive", true, false}, {"unavailable", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			manager, _, authority, now := setup(t)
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
	manager, _, _, _ := setup(t)
	policy := manager.opts.Policy.(*testPolicy)
	s, err := manager.Open(context.Background(), []byte("opaque"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PublishCredential([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	policy.err = errors.New("local PDP denied")
	called := false
	if err := s.WithCredential(context.Background(), "connector.read", func([]byte) error { called = true; return nil }); err == nil {
		t.Fatal("denied local policy allowed credential use")
	}
	if called || policy.calls != 1 {
		t.Fatalf("callback=%t policy calls=%d", called, policy.calls)
	}
}

func TestCredentialRetirementWaitsForUseAndIsSessionScoped(t *testing.T) {
	manager, _, _, _ := setup(t)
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
	entered, release, retired := make(chan struct{}), make(chan struct{}), make(chan struct{})
	go func() {
		_ = first.WithCredential(context.Background(), "connector.read", func(got []byte) error {
			if string(got) != "one-session" {
				t.Errorf("credential alias leaked: %q", got)
			}
			close(entered)
			<-release
			return nil
		})
	}()
	<-entered
	go func() { first.Retire(); close(retired) }()
	select {
	case <-retired:
		t.Fatal("retirement did not wait for in-flight use")
	case <-time.After(10 * time.Millisecond):
	}
	close(release)
	<-retired
	if err := first.WithCredential(context.Background(), "connector.read", func([]byte) error { return nil }); !errors.Is(err, ErrClosed) {
		t.Fatalf("retired use error = %v", err)
	}
	if err := second.WithCredential(context.Background(), "connector.read", func(got []byte) error {
		if string(got) != "other-session" {
			t.Errorf("unrelated session credential = %q", got)
		}
		return nil
	}); err != nil {
		t.Fatalf("unrelated session affected: %v", err)
	}
}
