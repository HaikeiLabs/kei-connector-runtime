package runtime

import (
	"context"
	"sync"
	"sync/atomic"
)

// IdentityAnswers keeps the control plane's last answer to an identity request,
// and lets a caller wait for the first request to finish. Unlike the identity
// the policy refresher passes on, it never comes from disk.
type IdentityAnswers struct {
	last  atomic.Pointer[Identity]
	once  sync.Once
	first chan struct{} // closed when a request has finished, answered or not
}

func NewIdentityAnswers() *IdentityAnswers {
	return &IdentityAnswers{first: make(chan struct{})}
}

// Record wraps ask, a request for the identity to the control plane. Send every
// identity request through it.
func (a *IdentityAnswers) Record(ask func(context.Context) (*Identity, error)) func(context.Context) (*Identity, error) {
	return func(ctx context.Context) (*Identity, error) {
		identity, err := ask(ctx)
		if err == nil && identity != nil {
			a.last.Store(identity)
		}
		a.once.Do(func() { close(a.first) })
		return identity, err
	}
}

// Last returns the last answer, nil before the first one.
func (a *IdentityAnswers) Last() *Identity { return a.last.Load() }

// Wait returns the last answer. Until one request has finished it waits, at
// most until ctx ends. A failed request ends the wait: while the control plane
// is down, nobody waits for it.
func (a *IdentityAnswers) Wait(ctx context.Context) *Identity {
	select {
	case <-a.first:
	case <-ctx.Done():
	}
	return a.Last()
}
