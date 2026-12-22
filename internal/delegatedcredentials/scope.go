// Package delegatedcredentials provides an unwired, in-memory lifecycle
// primitive for one isolated credential scope. It is not an authorization,
// identity, activation, lease, or session implementation.
package delegatedcredentials

import (
	"context"
	"errors"
	"sync"
)

var (
	// ErrRetired is returned when an operation targets a scope after retirement.
	ErrRetired = errors.New("delegated credential scope is retired")
	// ErrUnavailable is returned when an active scope has no published value.
	ErrUnavailable = errors.New("delegated credential scope has no value")
	// ErrAlreadyLoaded is returned after the scope's one load attempt was claimed.
	ErrAlreadyLoaded = errors.New("delegated credential scope load already claimed")
	// ErrDisposalFailed means disposal returned an error or panicked. If returned
	// by Retire, the scope is retired, but callers must not infer erasure. A
	// failed Load disposal alone does not retire the scope.
	ErrDisposalFailed = errors.New("delegated credential disposal failed")
)

// Scope owns at most one value. Create a fresh Scope for each independently
// authorized credential lifecycle. The loader's returned value is transferred
// to the scope even when the loader returns an error; therefore every returned
// value is passed to the disposer, including a generic zero value.
//
// With passes a shallow copy. Reference aliases may outlive the callback; this
// type cannot guarantee secure erasure or prevent copies retained by callers.
// Authorization, identity, leases, and release checks remain caller duties.
type Scope[T any] struct {
	mu         sync.Mutex
	cond       *sync.Cond
	retireDone chan struct{}
	retireErr  error
	retired    bool
	claimed    bool
	active     int
	value      T
	has        bool
}

// New creates an empty, active scope.
func New[T any]() *Scope[T] { return &Scope[T]{} }

// Load claims the scope's only load attempt before calling load. All later
// calls fail without invoking their loader, even if the first load failed.
// A returned value is transferred to dispose on load error or if retirement
// wins before publication. A load error does not retire the scope; it remains
// active and unavailable, though its only load attempt is claimed. A nil
// disposer is allowed and makes no erasure claim. load and dispose must not
// call Load or Retire on this scope; reentrant Load returns ErrAlreadyLoaded
// (or ErrRetired once retirement starts), while Retire would wait on its own
// active operation. They may call With (unavailable until publication, or
// retired after retirement starts). A blocked loader or disposer can make
// Retire wait without bound.
func (s *Scope[T]) Load(ctx context.Context, load func(context.Context) (T, error), dispose func(T) error) error {
	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		return ErrRetired
	}
	if s.claimed {
		s.mu.Unlock()
		return ErrAlreadyLoaded
	}
	s.claimed = true
	s.active++
	s.mu.Unlock()
	defer s.endOperation()

	value, err := load(ctx)
	if err != nil {
		if disposeSafely(value, dispose) != nil {
			s.recordRetirementDisposalFailure()
			return ErrDisposalFailed
		}
		return err
	}

	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		if disposeSafely(value, dispose) != nil {
			s.recordRetirementDisposalFailure()
			return ErrDisposalFailed
		}
		return ErrRetired
	}
	s.value, s.has = value, true
	s.mu.Unlock()
	return nil
}

// With calls fn with a shallow copy of the published value. The callback runs
// without the scope mutex, and retirement waits for it. fn may reenter With,
// but must not call Retire (which would wait for fn itself) or Load.
func (s *Scope[T]) With(fn func(T) error) error {
	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		return ErrRetired
	}
	if !s.has {
		s.mu.Unlock()
		return ErrUnavailable
	}
	value := s.value
	s.active++
	s.mu.Unlock()
	defer s.endOperation()
	return fn(value)
}

// Retire permanently closes the scope and waits until active loads and uses
// finish, then calls dispose once. Every concurrent caller waits for the same
// completion and receives the same result. The first caller's disposer wins;
// later disposer arguments are ignored. Disposal errors and panics become
// ErrDisposalFailed, which is shared by all callers. The held reference is
// detached before disposal, but failed disposal is not evidence of erasure.
// Disposal failures from active loads are also included in the shared result.
// A blocked loader or disposer can make Retire wait without bound. The disposer
// must not reenter Retire on this scope (it would wait on itself).
func (s *Scope[T]) Retire(dispose func(T) error) error {
	s.mu.Lock()
	if s.retired {
		done := s.retireDone
		s.mu.Unlock()
		<-done
		s.mu.Lock()
		err := s.retireErr
		s.mu.Unlock()
		return err
	}
	s.retired = true
	s.retireDone = make(chan struct{})
	done := s.retireDone
	if s.cond == nil {
		s.cond = sync.NewCond(&s.mu)
	}
	for s.active != 0 {
		s.cond.Wait()
	}
	value, has := s.value, s.has
	var zero T
	s.value, s.has = zero, false
	s.mu.Unlock()

	var err error
	if has && disposeSafely(value, dispose) != nil {
		err = ErrDisposalFailed
	}
	s.mu.Lock()
	if s.retireErr != nil {
		err = ErrDisposalFailed
	}
	s.retireErr = err
	close(done)
	s.mu.Unlock()
	return err
}

func (s *Scope[T]) recordRetirementDisposalFailure() {
	s.mu.Lock()
	s.retireErr = ErrDisposalFailed
	s.mu.Unlock()
}

func (s *Scope[T]) endOperation() {
	s.mu.Lock()
	s.active--
	if s.active == 0 && s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func disposeSafely[T any](value T, dispose func(T) error) (err error) {
	if dispose == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			err = ErrDisposalFailed
		}
	}()
	if dispose(value) != nil {
		return ErrDisposalFailed
	}
	return nil
}
