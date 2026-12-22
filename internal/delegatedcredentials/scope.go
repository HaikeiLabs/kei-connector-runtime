// Package delegatedcredentials provides an unwired, in-memory lifecycle
// primitive for one isolated credential scope. It is not an authorization,
// identity, activation, lease, or session implementation.
package delegatedcredentials

import (
	"context"
	"errors"
	"sync"
)

// ErrRetired is returned when an operation targets a scope after retirement.
var ErrRetired = errors.New("delegated credential scope is retired")

// ErrUnavailable is returned when an active scope has no published value.
var ErrUnavailable = errors.New("delegated credential scope has no value")

// Scope owns a value that must not be shared with another session. Create one
// Scope per independently authorized lifecycle; this type does not enforce
// that ownership rule or create identity keys for callers.
//
// Retire is permanent. It waits for active With callbacks, disposes the
// currently held value, and makes subsequent With calls fail. Loads run
// without holding the lifecycle lock; if Retire wins while a load is pending,
// the late value is disposed and never published. A credential already copied
// or used by a callback cannot be recalled. Callers must perform all identity,
// lease, policy, action, and credential-release checks separately.
type Scope[T any] struct {
	loadMu sync.Mutex
	mu     sync.RWMutex

	retired bool
	value   T
	has     bool
}

// New creates an empty, active scope. It does not validate or authorize a
// delegated session.
func New[T any]() *Scope[T] { return &Scope[T]{} }

// Load obtains a value and publishes it only while this scope is active.
// Concurrent loads are serialized. dispose must safely destroy the value and
// must not call back into this Scope. If a load completes after retirement,
// its value is disposed before Load returns and ErrRetired is returned.
func (s *Scope[T]) Load(
	ctx context.Context,
	load func(context.Context) (T, error),
	dispose func(T),
) error {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()

	s.mu.RLock()
	retired := s.retired
	s.mu.RUnlock()
	if retired {
		return ErrRetired
	}

	value, err := load(ctx)
	if err != nil {
		return err
	}

	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		dispose(value)
		return ErrRetired
	}
	old, hadOld := s.value, s.has
	s.value, s.has = value, true
	s.mu.Unlock()

	if hadOld {
		dispose(old)
	}
	return nil
}

// With calls fn with the currently published value while holding a read lock.
// Retire waits for callbacks already in progress; after Retire returns no With
// callback can still be using the scope. This is a lifecycle gate only, not a
// policy decision. fn must not call Retire on this scope.
func (s *Scope[T]) With(fn func(T) error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.retired {
		return ErrRetired
	}
	if !s.has {
		return ErrUnavailable
	}
	return fn(s.value)
}

// Retire permanently closes this scope and disposes its held value. It is
// idempotent. It cannot recall values previously copied outside With or undo
// provider-side effects. It does not retire any other Scope.
func (s *Scope[T]) Retire(dispose func(T)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.retired {
		return
	}
	s.retired = true
	if s.has {
		dispose(s.value)
		var zero T
		s.value = zero
		s.has = false
	}
}
