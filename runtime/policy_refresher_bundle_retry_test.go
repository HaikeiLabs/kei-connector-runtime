package runtime_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/harnessresync"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// refusal is the error of a bundle request that a server refused.
func refusal(t *testing.T, status int, retryAfter string) error {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(status)
	}))
	defer server.Close()
	workspace := "ws-fixture-0001"
	return connectorruntime.SyncPolicyBundle(context.Background(), policyTestConfig(server.URL, t.TempDir()),
		&connectorruntime.RuntimeIdentity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &workspace}, 5*time.Second)
}

// activateExample stores a bundle that was issued some time ago. It is valid
// for 12 hours from then.
func activateExample(t *testing.T, dir string, version int64, age time.Duration) {
	t.Helper()
	now := time.Now().UTC().Add(-age)
	store, err := policybundle.OpenStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Activate(bundleWithVersion(t, now, version), "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", now); err != nil {
		t.Fatal(err)
	}
}

// scenario is one run of a refresher on a fake clock.
type scenario struct {
	refresher *keiruntime.PolicyRefresher
	revoked   int
	// identity and bundle hold when it asked for each, in seconds since the start.
	identity, bundle []int
}

// newScenario returns a refresher whose n-th requests get these answers. Every
// random part of a wait is half of its range.
func newScenario(dir string, whoami, sync func(n int) error) *scenario {
	s, workspace, start := &scenario{}, "ws-fixture-0001", time.Now()
	since := func() int { return int(time.Since(start).Seconds()) }
	s.refresher = keiruntime.NewPolicyRefresher(policyTestConfig("http://control-plane.example", dir),
		func() (*keiruntime.Identity, error) {
			s.identity = append(s.identity, since())
			if err := whoami(len(s.identity)); err != nil {
				return nil, err
			}
			return &keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: &workspace, AgentID: "agent-1"}, nil
		},
		func(*keiruntime.Identity) error {
			s.bundle = append(s.bundle, since())
			return sync(len(s.bundle))
		},
		func(err error) bool { return errors.Is(err, errRevoked) }, func() { s.revoked++ })
	s.refresher.Jitter = func(d time.Duration) time.Duration { return d }
	s.refresher.Spread = func(d time.Duration) time.Duration { return d / 2 }
	return s
}

func (s *scenario) run(runFor time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), runFor)
	defer cancel()
	s.refresher.Run(ctx)
}

func known(int) error { return nil }

func TestBundleIsRetriedFastWithoutAValidOne(t *testing.T) {
	unavailable, limited := refusal(t, 503, ""), refusal(t, 429, "")
	always := func(err error) func(string, int) error { return func(string, int) error { return err } }
	poll := []int{0, 60, 120, 180}
	none := func(*testing.T, string) {}
	issued := func(age time.Duration) func(*testing.T, string) {
		return func(t *testing.T, dir string) { activateExample(t, dir, 42, age) }
	}
	unusable := func(want policybundle.State, change func([]byte) []byte) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			activateExample(t, dir, 42, 0)
			path := filepath.Join(dir, "policy", "bundle.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, change(b), 0o600); err != nil {
				t.Fatal(err)
			}
			store, err := policybundle.OpenStore(dir)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := store.Status(time.Now().UTC()); err != nil || got.State != want {
				t.Fatalf("state %q, %v, want %q", got.State, err, want)
			}
		}
	}
	const life = 12 * time.Hour
	fast := []int{0, 2, 6, 14, 30, 62, 122, 182}
	for _, tc := range []struct {
		name   string
		stored func(*testing.T, string)
		sync   func(dir string, n int) error
		want   []int
	}{
		{"503", none, always(unavailable), fast},
		{"429", none, always(limited), fast},
		{"503 with Retry-After", none, always(refusal(t, 503, "5")), []int{0, 6, 13, 22, 38, 70, 130, 190}},
		{"429 with Retry-After", none, always(refusal(t, 429, "5")), []int{0, 6, 13, 22, 38, 70, 130, 190}},
		{"Retry-After without a valid value", none, always(refusal(t, 429, "soon")), fast},
		{"Retry-After of a day counts as five minutes", none, always(refusal(t, 503, "86400")), []int{0, 301}},
		{"another error", none, always(refusal(t, 500, "5")), poll},
		{"502", none, always(refusal(t, 502, "")), fast},
		{"504", none, always(refusal(t, 504, "")), fast},
		{"token refused", none, always(refusal(t, 401, "5")), poll},
		{"access denied", none, always(refusal(t, 403, "5")), poll},
		{"no connection", none, always(errors.New("no connection")), poll},
		{"not ready", none, always(nil), poll},
		{"503 with a bundle", issued(0), always(refusal(t, 503, "5")), poll},
		{"429 with a bundle", issued(0), always(refusal(t, 429, "5")), poll},
		{"503 with a stale bundle", issued(life - time.Hour), always(unavailable), poll},
		{"503 with an expired bundle", issued(life + time.Hour), always(unavailable), fast},
		{"429 with an expired bundle", issued(life + time.Hour), always(limited), fast},
		{"503 with an expired bundle and Retry-After", issued(life + time.Hour), always(refusal(t, 503, "5")), []int{0, 6, 13, 22, 38, 70, 130, 190}},
		{"another error with an expired bundle", issued(life + time.Hour), always(refusal(t, 500, "")), poll},
		{"503 with a changed bundle", unusable(policybundle.Invalid, func(b []byte) []byte { return append(b, '\n') }), always(unavailable), fast},
		{"503 with an unsupported bundle", unusable(policybundle.Unsupported, func([]byte) []byte { return []byte("{}") }), always(unavailable), fast},
		// The poll that is due after the expiry is the first to be repeated fast.
		{"the bundle expires while a poll waits", issued(life - 90*time.Second), always(unavailable), []int{0, 60, 120, 122, 126, 134, 150, 182}},
		{"the bundle expires at the moment of a poll", issued(life - 60*time.Second), always(unavailable), []int{0, 60, 62, 66, 74, 90, 122, 182}},
		{"the bundle expires while a poll waits, then a new one comes", issued(life - 90*time.Second), func(dir string, n int) error {
			if n == 5 {
				activateExample(t, dir, 43, 0)
				return nil
			}
			return unavailable
		}, []int{0, 60, 120, 122, 126, 186}},
		{"a bundle at the third try, then 503", none, func(dir string, n int) error {
			if n == 3 {
				activateExample(t, dir, 43, 0)
				return nil
			}
			return unavailable
		}, []int{0, 2, 6, 66, 126, 186}},
		{"another error between two 503", none, func(_ string, n int) error {
			if n == 3 {
				return errors.New("no connection")
			}
			return unavailable
		}, []int{0, 2, 6, 66, 68, 72, 80, 96, 128, 188}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				tc.stored(t, dir)
				runFor := 200 * time.Second
				if tc.want[1] > 200 {
					runFor = 600 * time.Second
				}
				s := newScenario(dir, known, func(n int) error { return tc.sync(dir, n) })
				s.run(runFor)
				got := s.bundle
				if !slices.Equal(got, tc.want) {
					t.Errorf("asked for the bundle after %v seconds, want %v", got, tc.want)
				}
			})
		})
	}
}

// A repeat after a few seconds is one request, not two. But the first bundle
// must not come with a list of agents from before the repeats.
func TestIdentityRequestsDuringFastBundleRetries(t *testing.T) {
	refused, later := refusal(t, 503, ""), refusal(t, 429, "10")
	never := func(err error) func(string, int) error { return func(string, int) error { return err } }
	bundleAt := func(at int) func(string, int) error {
		return func(dir string, n int) error {
			if n < at {
				return refused
			}
			if n == at {
				activateExample(t, dir, 42, 0)
			}
			return nil
		}
	}
	from := func(at int, err error) func(int) error {
		return func(n int) error {
			if n < at {
				return nil
			}
			return err
		}
	}
	second := func(err error) func(int) error {
		return func(n int) error {
			if n == 2 {
				return err
			}
			return nil
		}
	}
	for _, tc := range []struct {
		name             string
		whoami           func(int) error
		sync             func(string, int) error
		identity, bundle []int
		revoked          int
	}{
		{"no bundle", known, never(refused), []int{0, 30, 62, 122, 182}, []int{0, 2, 6, 14, 30, 62, 122, 182}, 0},
		{"no bundle, and the identity requests fail too", from(2, errUnreachable), never(later), []int{0, 37, 87, 147}, []int{0, 11, 23, 37, 55, 87, 147}, 0},
		{"a bundle at once", known, bundleAt(1), []int{0, 60, 120, 180}, []int{0, 60, 120, 180}, 0},
		{"a bundle at a repeat without an identity request", known, bundleAt(3), []int{0, 6, 66, 126, 186}, []int{0, 2, 6, 66, 126, 186}, 0},
		{"a bundle at a repeat with one", known, bundleAt(5), []int{0, 30, 90, 150}, []int{0, 2, 6, 14, 30, 90, 150}, 0},
		{"a bundle, but the identity request after it fails", second(errUnreachable), bundleAt(3), []int{0, 6, 66, 126, 186}, []int{0, 2, 6, 66, 126, 186}, 0},
		{"a bundle, but the installation is revoked", from(2, errRevoked), bundleAt(3), []int{0, 6, 66, 126, 186}, []int{0, 2, 6}, 4},
		{"the bundle is not ready at a repeat", known, func(_ string, n int) error {
			if n == 3 {
				return nil
			}
			return refused
		}, []int{0, 66, 96, 128, 188}, []int{0, 2, 6, 66, 68, 72, 80, 96, 128, 188}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				s := newScenario(dir, tc.whoami, func(n int) error { return tc.sync(dir, n) })
				s.run(200 * time.Second)
				if !slices.Equal(s.identity, tc.identity) || !slices.Equal(s.bundle, tc.bundle) || s.revoked != tc.revoked {
					t.Errorf("identity after %v, bundle after %v, revoked %d times\nwant          %v,              %v,         %d", s.identity, s.bundle, s.revoked, tc.identity, tc.bundle, tc.revoked)
				}
			})
		})
	}
}

// AfterSync works on the identity in use, so it runs after the new one is in
// place, and a revocation is the last thing it hears. The desktop config check
// runs for a new bundle, but not after a revocation.
func TestIdentityAfterTheFirstBundleComesBeforeAfterSync(t *testing.T) {
	refused := refusal(t, 503, "")
	for _, tc := range []struct {
		name string
		err  error // of the identity request after the bundle
		want []string
		// checks is how often the desktop config is checked.
		checks int
	}{
		{"known", nil, []string{"identity", "failed", "identity", "synced"}, 1},
		{"failed", errUnreachable, []string{"identity", "failed", "synced"}, 1},
		{"revoked", errRevoked, []string{"identity", "failed", "revoked"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				var got []string
				s := newScenario(dir, func(n int) error {
					if n == 1 {
						return nil
					}
					return tc.err
				}, func(n int) error {
					if n == 1 {
						return refused
					}
					activateExample(t, dir, 42, 0)
					return nil
				})
				desktop := countingRunner{checked: make(chan struct{}, 4)}
				s.refresher.HarnessResync = harnessresync.New(desktop, func() bool { return true }, time.Hour, "")
				s.refresher.OnIdentity = func(*keiruntime.Identity) { got = append(got, "identity") }
				s.refresher.AfterSync = func(err error) {
					switch {
					case err == nil:
						got = append(got, "synced")
					case errors.Is(err, keiruntime.ErrInstallationRevoked):
						got = append(got, "revoked")
					default:
						got = append(got, "failed")
					}
				}
				s.run(10 * time.Second)
				if !slices.Equal(got, tc.want) {
					t.Errorf("order %v, want %v", got, tc.want)
				}
				if checks := len(desktop.checked); checks != tc.checks {
					t.Errorf("checked the desktop config %d times, want %d", checks, tc.checks)
				}
			})
		})
	}
}

// Once the waits have grown to the poll interval, they have its usual jitter.
// The interval in an expired bundle no longer counts.
func TestLongBundleRetriesHaveTheNormalJitter(t *testing.T) {
	earliest, latest := time.Duration(0), func(d time.Duration) time.Duration { return d }
	for _, tc := range []struct {
		name       string
		retryAfter string
		interval   int
		jitter     time.Duration // percent of the interval
		spread     func(time.Duration) time.Duration
		want       []int
	}{
		{"earliest", "", 60, 90, func(time.Duration) time.Duration { return earliest }, []int{0, 1, 3, 7, 15, 31, 85, 139}},
		{"latest", "", 60, 110, latest, []int{0, 3, 9, 21, 45, 93, 159, 225}},
		{"earliest, Retry-After of a minute", "60", 60, 90, func(time.Duration) time.Duration { return earliest }, []int{0, 60, 120, 180, 240, 300, 360, 420}},
		{"latest, Retry-After of a minute", "60", 60, 110, latest, []int{0, 62, 126, 194, 270, 362, 428, 494}},
		{"latest, Retry-After of two minutes", "120", 60, 110, latest, []int{0, 122, 246, 374, 510, 662, 788, 914}},
		{"latest, the expired bundle asked for five minutes", "", 300, 110, latest, []int{0, 3, 9, 21, 45, 93, 159, 225}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			refused, dir := refusal(t, 503, tc.retryAfter), t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				issued := time.Now().UTC().Add(-13 * time.Hour)
				store, err := policybundle.OpenStore(dir)
				if err != nil {
					t.Fatal(err)
				}
				body := bytes.Replace(unsignedExampleBundle(t, issued), []byte(`"poll_interval_seconds": 60`), fmt.Appendf(nil, `"poll_interval_seconds": %d`, tc.interval), 1)
				if _, err := store.Activate(body, "inst-fixture-0001", "org-fixture-0001", "ws-fixture-0001", issued); err != nil {
					t.Fatal(err)
				}
				s := newScenario(dir, known, func(int) error { return refused })
				s.refresher.Jitter = func(d time.Duration) time.Duration { return d * tc.jitter / 100 }
				s.refresher.Spread = tc.spread
				s.run(time.Duration(tc.want[len(tc.want)-1]+1) * time.Second)
				if !slices.Equal(s.bundle, tc.want) {
					t.Errorf("asked for the bundle after %v seconds, want %v", s.bundle, tc.want)
				}
			})
		})
	}
}

// Runtimes that start together must not come back together.
func TestSpreadUsesItsWholeRange(t *testing.T) {
	r := keiruntime.NewPolicyRefresher(nil, nil, nil, nil, nil)
	low, high := time.Hour, time.Duration(0)
	for range 1000 {
		d := r.Spread(2 * time.Second)
		low, high = min(low, d), max(high, d)
	}
	if low < 0 || low > 200*time.Millisecond || high < 1800*time.Millisecond || high > 2*time.Second {
		t.Errorf("1000 values between %v and %v, want them from 0 to 2s", low, high)
	}
}
