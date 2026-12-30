package runtime_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

var (
	errUnreachable = errors.New("control plane unreachable")
	errRevoked     = errors.New("revoked")
)

// refresherWaits runs a refresher whose identity requests get answers, one
// after the other and the last one from then on. It returns how long the loop
// wanted to wait after each of the first n requests, without jitter, and every
// identity it gave out.
func refresherWaits(t *testing.T, dir string, n int, answers ...error) (waits []time.Duration, identities []*keiruntime.Identity) {
	t.Helper()
	workspace := "ws-fixture-0001"
	var asked atomic.Int32
	r := keiruntime.NewPolicyRefresher(
		policyTestConfig("http://control-plane.example", dir),
		func() (*keiruntime.Identity, error) {
			i := int(asked.Add(1)) - 1
			if err := answers[min(i, len(answers)-1)]; err != nil {
				return nil, err
			}
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &workspace, AgentID: "agent-1"}, nil
		},
		func(*keiruntime.Identity) error { return nil },
		func(err error) bool { return errors.Is(err, errRevoked) }, func() {},
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wait, tick, done := make(chan time.Duration), make(chan time.Time), make(chan struct{})
	r.Jitter = func(d time.Duration) time.Duration { return d }
	r.After = func(d time.Duration) <-chan time.Time { wait <- d; return tick }
	r.OnIdentity = func(id *keiruntime.Identity) { identities = append(identities, id) }
	go func() { defer close(done); r.Run(ctx) }()
	for i := range n {
		if i > 0 {
			tick <- time.Now()
		}
		select {
		case d := <-wait:
			waits = append(waits, d)
		case <-time.After(5 * time.Second):
			t.Fatal("the refresher did not wait for its next try")
		}
	}
	cancel()
	<-done
	return waits, identities
}

func seconds(s ...int) (d []time.Duration) {
	for _, n := range s {
		d = append(d, time.Duration(n)*time.Second)
	}
	return d
}

func withBundle(t *testing.T) string {
	t.Helper()
	dir, now := t.TempDir(), time.Now().UTC()
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(unsignedExampleBundle(t, now), "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestIdentityIsRetriedFastUntilTheFirstAnswer(t *testing.T) {
	empty := func(t *testing.T) string { return t.TempDir() }
	for _, tc := range []struct {
		name    string
		dir     func(*testing.T) string
		answers []error
		want    []time.Duration
	}{
		{"no answer, with a saved bundle", withBundle, []error{errUnreachable}, seconds(2, 4, 8, 16, 32, 60, 60)},
		{"no answer, without a bundle", empty, []error{errUnreachable}, seconds(2, 4, 8, 16, 32, 60, 60)},
		{"an answer at once", withBundle, []error{nil}, seconds(60, 60)},
		{"an answer at the third try", withBundle, []error{errUnreachable, errUnreachable, nil}, seconds(2, 4, 60, 60)},
		{"an outage after the first answer", withBundle, []error{nil, errUnreachable}, seconds(60, 60, 60)},
		{"revoked", withBundle, []error{errRevoked}, seconds(60, 60)},
		{"revoked, then an outage", withBundle, []error{errRevoked, errUnreachable}, seconds(60, 60)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, _ := refresherWaits(t, tc.dir(t), len(tc.want), tc.answers...)
			if !slices.Equal(got, tc.want) {
				t.Errorf("waits %v, want %v", got, tc.want)
			}
		})
	}
}

// The assigned agent is known only from an answer of this run. Until then the
// identity has none, and decisions deny.
func TestIdentityFromTheBundleHasNoAgent(t *testing.T) {
	_, got := refresherWaits(t, withBundle(t), 2, errUnreachable, nil)
	if len(got) != 2 || got[0].AgentID != "" || len(got[0].AgentIDs) != 0 || got[1].AgentID != "agent-1" {
		t.Errorf("identities %+v, want one without an agent and then agent-1", got)
	}
}
