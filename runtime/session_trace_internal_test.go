package runtime

import (
	"context"
	"net/http/httptest"
	"runtime"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// TestSessionGetWaitAndTheOwnerSession: a policy refresh replaces the owner
// session under ownerMu, and most requests read it. A GET /v1/session that waits
// for the first answer must not hold that lock, and the owner session itself has
// no trace to wait for.
func TestSessionGetWaitAndTheOwnerSession(t *testing.T) {
	for _, tc := range []struct {
		name   string
		owner  bool
		wantIn time.Duration
	}{
		{name: "named session", wantIn: maxFirstAnswerWait},
		{name: "owner session", owner: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := NewLocalPDP(nil, nil)
			t.Cleanup(l.Close)
			id, err := l.Sessions.Create(pdp.Subject{UserID: "u-alice", Status: pdp.StatusLinked})
			if err != nil {
				t.Fatal(err)
			}
			if tc.owner {
				l.tokenlessOwnerSession, l.ownerID = true, id
			}
			l.SetFirstPartyTraceResolver(sessionid.New())
			synctest.Test(t, func(t *testing.T) {
				var features CatalogFeatures
				features.Set([]string{FeatureSpawnedRunsV1})
				l.SetCatalogFeatures(&features)
				l.SetIdentityAnswers(NewIdentityAnswers()) // no request finishes

				req := httptest.NewRequest("GET", "/v1/session", nil)
				session.SetHeader(req, id)
				start, took := time.Now(), make(chan time.Duration, 1)
				go func() {
					l.handleSessionGet(httptest.NewRecorder(), req)
					took <- time.Since(start)
				}()
				synctest.Wait() // the GET waits or has answered
				if !l.ownerMu.TryLock() {
					t.Error("the owner lock is held during the wait")
				} else {
					l.ownerMu.Unlock()
				}
				if got := <-took; got != tc.wantIn {
					t.Errorf("GET took %s, want %s", got, tc.wantIn)
				}
			})
		})
	}
}

// TestIdentityAnswersStoresBeforeItReleases: whoever stops waiting because a
// request was answered finds the answer. The window for a wrong order is short,
// so it is tried often.
func TestIdentityAnswersStoresBeforeItReleases(t *testing.T) {
	for range 5000 {
		a := NewIdentityAnswers()
		ask := a.Record(func(context.Context) (*Identity, error) { return &Identity{ID: "inst-fixture-0001"}, nil })
		var spinning atomic.Bool
		found := make(chan bool)
		go func() {
			spinning.Store(true)
			for {
				select {
				case <-a.first:
					found <- a.Last() != nil
					return
				default:
					runtime.Gosched()
				}
			}
		}()
		for !spinning.Load() {
			runtime.Gosched()
		}
		_, _ = ask(context.Background())
		if !<-found {
			t.Fatal("the wait ended before the answer was stored")
		}
	}
}
