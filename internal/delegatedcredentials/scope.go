// Package delegatedcredentials provides an unwired, in-memory lifecycle
// primitive for one isolated credential scope. It is not an authorization,
// identity, activation, lease, or session implementation.
package delegatedcredentials

import (
	"context"
	"errors"
	"reflect"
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
// Retire is permanent. It waits for active With and Load operations, detaches
// and disposes the held value, and makes subsequent With calls fail. A
// credential already copied or used by a callback cannot be recalled. Callers
// must perform all identity, lease, policy, action, and credential-release
// checks separately. With passes a shallow copy; pointer, map, slice, and
// other reference aliases may outlive the callback. This is not secure erasure
// and does not guarantee safety for copies or aliases retained outside it.
type Scope[T any] struct {
	loadMu sync.Mutex
	mu     sync.Mutex
	cond   *sync.Cond

	retired bool
	active  int
	value   T
	has     bool
}

// New creates an empty, active scope. It does not validate or authorize a
// delegated session.
func New[T any]() *Scope[T] { return &Scope[T]{} }

// Load obtains a value and publishes it only while this scope is active.
// Concurrent loads are serialized. Ownership of the returned value transfers
// to Scope even when load returns an error; a non-zero returned value on error
// is disposed before Load returns. A nil disposer is allowed. load and dispose
// must not call Load or Retire on this scope: Load is serialized, and Retire
// waits for the active Load operation. With is safe from these callbacks.
// If retirement wins while a load is pending, the loaded value is disposed
// and never published.
func (s *Scope[T]) Load(
	ctx context.Context,
	load func(context.Context) (T, error),
	dispose func(T),
) error {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()

	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		return ErrRetired
	}
	s.active++
	s.mu.Unlock()
	defer s.endOperation()

	value, err := load(ctx)
	if err != nil {
		disposeNonZero(value, dispose)
		return err
	}

	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		disposeValue(value, dispose)
		return ErrRetired
	}
	old, hadOld := s.value, s.has
	s.value, s.has = value, true
	s.mu.Unlock()

	if hadOld {
		disposeValue(old, dispose)
	}
	return nil
}

// With calls fn with a copy of the currently published value. The callback
// runs without the scope mutex; concurrent Retire waits for it to finish. fn
// may call With again, but must not call Load or Retire on this scope. In
// particular, calling Retire from fn would wait for fn itself.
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

// Retire permanently closes the scope and disposes its held value. It is
// idempotent. The held reference is cleared before calling dispose, including
// when dispose panics. With after retirement is safe and returns ErrRetired.
// The disposer called by Load must not call Load or Retire on this scope;
// Retire's disposer may call With or Retire. Retire cannot recall values
// previously copied outside With or undo provider-side effects. It does not
// retire any other Scope.
func (s *Scope[T]) Retire(dispose func(T)) {
	s.mu.Lock()
	if s.retired {
		s.mu.Unlock()
		return
	}
	s.retired = true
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
	if has {
		disposeValue(value, dispose)
	}
}

func (s *Scope[T]) endOperation() {
	s.mu.Lock()
	s.active--
	if s.active == 0 && s.cond != nil {
		s.cond.Broadcast()
	}
	s.mu.Unlock()
}

func disposeValue[T any](value T, dispose func(T)) {
	if dispose != nil {
		dispose(value)
	}
}

func disposeNonZero[T any](value T, dispose func(T)) {
	if dispose == nil {
		return
	}
	reflected := reflect.ValueOf(value)
	if reflected.IsValid() && !reflected.IsZero() {
		dispose(value)
	}
}
