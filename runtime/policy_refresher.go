package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/harnessresync"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

const (
	defaultPolicyPollInterval = 60 * time.Second
	minPolicyPollInterval     = 30 * time.Second
	maxPolicyPollInterval     = 300 * time.Second
	// failureLogInterval suppresses repeated failure logs: at most one log
	// per N polls while the store state does not change.
	failureLogInterval = 10
	// firstIdentityRetry is the wait after the first identity request that
	// got no answer. It doubles with each further one.
	firstIdentityRetry = 2 * time.Second
	// firstBundleRetry is the middle of the wait after the first refused
	// bundle request of a runtime without a valid bundle. It doubles with each
	// further one.
	firstBundleRetry = 2 * time.Second
	// identityReuse is how long such a repeat goes without asking for the
	// identity again.
	identityReuse = 30 * time.Second
)

// PolicyRefresher keeps the persisted bundle current inside `kei-proxy serve`
// (the bundle contract): it polls on the bundle's advised interval, clamped to
// [30 s, 300 s] with ±10 % jitter, and holds the state directory's refresher
// lock so only one process refreshes. A failed refresh never replaces the
// active bundle; it ages into stale_but_valid and then expires on time.
//
// Until the control plane has answered the first identity request, decisions
// deny for lack of an assigned agent. So that request is repeated after 2 s,
// 4 s and so on, up to the poll interval.
//
// Without a valid bundle they deny too: none yet, or an expired one. While that
// is so, a bundle request that got a 429, 502, 503 or 504 is repeated after
// about 2 s, 4 s and so on, up to the poll interval, and not before the
// answer's Retry-After.
type PolicyRefresher struct {
	cfg     PolicyConfig
	timeout time.Duration
	whoami  IdentityFunc
	sync    SyncBundleFunc
	// OnIdentity runs when identity is first resolved (from whoami or
	// seeded from the persisted bundle state at startup).
	OnIdentity func(*Identity)
	// AfterSync runs after every sync attempt with its result.
	AfterSync func(error)
	// OnBootstrap runs once with the result of the first policy sync attempt.
	OnBootstrap   func(error)
	bootstrapDone bool
	// After is the timer factory for poll intervals. Exported for testing.
	After func(time.Duration) <-chan time.Time
	// Jitter is the jitter function applied to each poll interval. Exported for testing.
	Jitter func(time.Duration) time.Duration
	// Spread returns a random time from 0 to d. It is added to the wait for a
	// valid bundle. Exported for testing.
	Spread func(d time.Duration) time.Duration
	// CheckRevocation tests whether an identity error is a revocation.
	CheckRevocation func(error) bool
	// RevokeState clears the local policy state on revocation.
	RevokeState func()
	// HarnessResync, when set, runs beside the loop while it holds the
	// refresher lock and is told about each successful refresh.
	HarnessResync *harnessresync.Resyncer
	// FirstPartyLifecycle, when set, receives one bounded bundle_stale
	// first-party record per non-stale-to-stale transition of the policy
	// store. The audit lane keeps per-poll failure logging; the first-party
	// lane stays transition-only so a long outage cannot flood the queue.
	FirstPartyLifecycle diagnostics.FirstPartyLifecycleRecorder
	// lastFailureState is the store state the last failure was logged at;
	// used to detect state transitions for rate-limited logging.
	lastFailureState policybundle.State
	// failureLogTick counts consecutive failure polls; reset on success.
	failureLogTick int
	// answered is set once an identity request of this run got an answer, a
	// revocation included. identityRetry is the last wait before that.
	answered      bool
	identityRetry time.Duration
	// bundleRetry is the middle of the last wait for a valid bundle, 0 when
	// the last wait was a normal one.
	bundleRetry time.Duration
	// stateDirClaimed means the caller already holds the refresher lock
	// through ClaimStateDir, so Run must not take it again.
	stateDirClaimed bool
}

// NewPolicyRefresher creates a PolicyRefresher bound to the given config
// and identity/sync closures.
func NewPolicyRefresher(cfg PolicyConfig, whoami IdentityFunc, sync SyncBundleFunc, checkRevocation func(error) bool, revokeState func()) *PolicyRefresher {
	timeout := 10 * time.Second
	return &PolicyRefresher{
		cfg:             cfg,
		timeout:         timeout,
		whoami:          whoami,
		sync:            sync,
		CheckRevocation: checkRevocation,
		RevokeState:     revokeState,
		After:           time.After,
		Jitter:          PolicyJitter,
		Spread:          func(d time.Duration) time.Duration { return rand.N(d + 1) },
	}
}

// Run starts the refresh loop. It blocks until ctx is cancelled.
func (r *PolicyRefresher) Run(ctx context.Context) {
	store, err := policybundle.OpenStore(r.cfg.PolicyStateDir())
	if err != nil {
		slog.Error("policy refresher cannot open state directory; runtime stays deny-only", "error", err)
		return
	}
	if !r.stateDirClaimed {
		release, err := store.LockRefresher()
		if errors.Is(err, policybundle.ErrRefresherLocked) {
			slog.Info("policy refresher already running for this state directory")
			return
		}
		if err != nil {
			slog.Error("policy refresher lock failed; runtime stays deny-only", "error", err)
			return
		}
		defer release()
	}
	if r.HarnessResync != nil {
		resyncCtx, stopResync := context.WithCancel(ctx)
		resyncDone := make(chan struct{})
		go func() {
			defer close(resyncDone)
			r.HarnessResync.Run(resyncCtx)
		}()
		defer func() {
			stopResync()
			<-resyncDone
		}()
	}

	// Seed identity from the persisted bundle state so the evaluator is
	// available even when the control plane is unreachable at startup.
	// whoami becomes a REFRESH rather than a gate.
	identity := seedIdentityFromStore(store, time.Now().UTC())
	if identity != nil && r.OnIdentity != nil {
		r.OnIdentity(identity)
	}

	var askedAt time.Time
	for {
		// Only a fast repeat for a valid bundle goes without the identity.
		ask := r.bundleRetry == 0 || time.Since(askedAt) >= identityReuse
		if ask {
			askedAt = time.Now()
			identity = r.refreshIdentity(ctx, identity)
		}
		var syncErr error
		if identity != nil {
			beforeState := store.State()
			err := r.sync(identity)
			syncErr = err
			if !ask && err == nil && hasValidBundle(store) {
				// The known identity is from before the repeats, and so is its
				// list of agents.
				identity = r.refreshIdentity(ctx, identity)
			}
			if !r.bootstrapDone {
				r.bootstrapDone = true
				if r.OnBootstrap != nil {
					r.OnBootstrap(err)
				}
			}
			afterState := store.State()
			if err != nil && ctx.Err() == nil {
				r.logSyncFailure(err, beforeState, afterState)
				r.recordFirstPartyBundleStale(beforeState, afterState)
			} else if err == nil {
				// Sync succeeded or returned nil (409). Check if the store
				// state indicates a failure (e.g. 409 on cold start).
				r.failureLogTick = 0
				r.lastFailureState = ""
				if r.HarnessResync != nil && identity != nil {
					r.HarnessResync.BundleRefreshed(bundleKey(store))
				}
			}
			if identity != nil { // else a revocation has been notified
				r.notify(err)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-r.After(r.nextWait(store, identity, syncErr)):
		}
	}
}

// refreshIdentity asks for the identity and returns it. It tolerates a failure
// when there is a known one, from an earlier answer or the persisted state, and
// returns that. After a revocation it returns nil.
func (r *PolicyRefresher) refreshIdentity(ctx context.Context, known *Identity) *Identity {
	refreshed, err := r.whoami()
	switch {
	case err == nil && refreshed != nil:
		r.answered = true
		if r.OnIdentity != nil {
			r.OnIdentity(refreshed)
		}
		return refreshed
	case r.CheckRevocation != nil && r.CheckRevocation(err):
		r.RevokeState()
		r.notify(ErrInstallationRevoked)
		r.answered = true
		return nil
	case ctx.Err() == nil && known == nil:
		slog.Warn("policy refresher identity unavailable; runtime stays deny-only until it resolves", "error", err)
	}
	return known
}

// nextWait returns how long to wait before the next requests: the poll
// interval, or less while no identity request of this run got an answer, or
// while there is no valid bundle and the last request for one was refused for
// now.
func (r *PolicyRefresher) nextWait(store *policybundle.Store, identity *Identity, syncErr error) time.Duration {
	poll := PollInterval(store, identity)
	if !r.answered {
		r.identityRetry = min(max(2*r.identityRetry, firstIdentityRetry), poll)
		return r.Jitter(r.identityRetry)
	}
	retryAfter, refused := refusedForNow(syncErr)
	if !refused || hasValidBundle(store) {
		r.bundleRetry = 0
		return r.Jitter(poll)
	}
	retryAfter = min(retryAfter, maxPolicyPollInterval)
	r.bundleRetry = min(max(2*r.bundleRetry, firstBundleRetry), poll)
	if r.bundleRetry == poll {
		return max(r.Jitter(poll), retryAfter+r.Spread(poll/10))
	}
	// The wide spread keeps runtimes that started together apart.
	return max(r.bundleRetry/2, retryAfter) + r.Spread(r.bundleRetry)
}

// refusedForNow reports whether the answer to a bundle request says to try
// again later, and its Retry-After, 0 without one. A gateway answers 502 or 504
// while the service behind it restarts.
func refusedForNow(err error) (retryAfter time.Duration, refused bool) {
	var bre *bundleRefreshError
	if !errors.As(err, &bre) {
		return 0, false
	}
	switch bre.HTTPStatus {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return bre.retryAfter, true
	}
	return 0, false
}

// hasValidBundle is false when every decision denies for lack of a bundle: it
// is missing, expired or unusable. A stale one still decides.
func hasValidBundle(store *policybundle.Store) bool {
	status, err := store.Status(time.Now().UTC())
	return err != nil || status.State == policybundle.Active || status.State == policybundle.Stale
}

// seedIdentityFromStore tries to build an Identity from the persisted policy
// state file. It returns nil when no audience is available (cold start,
// revoked store, or corrupt state), which means the loop falls through to
// the normal whoami-as-gate path.
//
// now is the reference time for status checks (expiry, staleness). Tests
// should pass a synthetic time to verify expired-bundle behaviour.
func seedIdentityFromStore(store *policybundle.Store, now time.Time) *Identity {
	status, err := store.Status(now)
	if err != nil {
		return nil
	}
	if status.Audience == nil || status.Audience.InstallationID == "" || status.Audience.OrgID == "" || status.Audience.WorkspaceID == "" {
		return nil
	}
	// Do not seed from a store that has been explicitly revoked — the
	// loop must first re-resolve identity via whoami before allowing
	// any policy decisions.
	if status.State == policybundle.Revoked {
		return nil
	}
	return &Identity{
		ID:          status.Audience.InstallationID,
		OrgID:       status.Audience.OrgID,
		WorkspaceID: &status.Audience.WorkspaceID,
		// AgentID and AgentIDs stay empty: only whoami knows the assigned
		// agents. The evaluator can be built without them, but it denies
		// every tool call with agent_not_assigned until whoami answers. They
		// are not kept on disk on purpose: an agent that was unassigned
		// since could then permit calls.
	}
}

// recordFirstPartyBundleStale ships one bundle_stale first-party record when
// a failed sync leaves the store transitioning into stale_but_valid. Repeated
// failures while the store is already stale stay silent; a successful sync
// resets the transition.
func (r *PolicyRefresher) recordFirstPartyBundleStale(before, after policybundle.State) {
	if r.FirstPartyLifecycle == nil || after != policybundle.Stale || before == after {
		return
	}
	r.FirstPartyLifecycle.RecordBundleStaleLog()
}

// logSyncFailure logs a policy sync failure with rate-limiting and structured
// attributes. It fires unconditionally on a state transition and at most every
// failureLogInterval polls while the state remains the same.
func (r *PolicyRefresher) logSyncFailure(err error, before, after policybundle.State) {
	r.failureLogTick++

	stateChanged := before != after
	shouldLog := stateChanged || r.failureLogTick == 1 || r.failureLogTick%failureLogInterval == 0
	if !shouldLog {
		return
	}

	attrs := []any{"error", err}
	var bre *bundleRefreshError
	if errors.As(err, &bre) {
		attrs = append(attrs, bre.logFields()...)
	}
	if stateChanged {
		attrs = append(attrs, "state_transition", string(before)+"->"+string(after))
	}
	slog.Warn("policy bundle refresh failed; the active bundle stays until it expires", attrs...)

	r.lastFailureState = after
}

// bundleKey identifies the active bundle, so a resync check runs only when
// the refresh changed it.
func bundleKey(store *policybundle.Store) string {
	status, err := store.Status(time.Now().UTC())
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%s/%d/%s", status.BundleID, status.BundleVersion, status.BundleDigest)
}

func (r *PolicyRefresher) notify(err error) {
	if r.AfterSync != nil {
		r.AfterSync(err)
	}
}

// PollInterval is the active bundle's advised interval, clamped, or the
// default when no bundle is active.
func PollInterval(store *policybundle.Store, identity *Identity) time.Duration {
	if identity == nil || identity.WorkspaceID == nil {
		return defaultPolicyPollInterval
	}
	status, err := store.Status(time.Now().UTC())
	if err != nil || status.PollIntervalSeconds == 0 {
		return defaultPolicyPollInterval
	}
	return ClampPollInterval(time.Duration(status.PollIntervalSeconds) * time.Second)
}

// ClampPollInterval clamps d to [minPolicyPollInterval, maxPolicyPollInterval].
func ClampPollInterval(d time.Duration) time.Duration {
	return min(max(d, minPolicyPollInterval), maxPolicyPollInterval)
}

// PolicyJitter spreads d by ±10 %.
func PolicyJitter(d time.Duration) time.Duration {
	spread := int64(d) / 10
	return d - time.Duration(spread) + time.Duration(rand.Int64N(2*spread+1))
}

// StartPolicyRefresher starts the policy-bundle refresh loop in a background
// goroutine. It is a no-op when IsRuntime() is false. The returned stop
// function blocks until the refresher has shut down.
//
// This follows the same pattern as StartCollector so callers (serve.go and
// runtime.go) have a uniform way to start background runtime loops.
func StartPolicyRefresher(
	ctx context.Context,
	cfg PolicyConfig,
	whoami IdentityFunc,
	sync SyncBundleFunc,
	checkRevocation func(error) bool,
	revokeState func(),
	onIdentity func(*Identity),
	afterSync func(error),
	opts ...RefresherOption,
) (stop func()) {
	if !cfg.IsRuntime() {
		return func() {}
	}
	refresher := NewPolicyRefresher(cfg, whoami, sync, checkRevocation, revokeState)
	refresher.OnIdentity = onIdentity
	refresher.AfterSync = afterSync
	for _, opt := range opts {
		opt(refresher)
	}

	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		refresher.Run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// RefresherOption configures a PolicyRefresher started by
// StartPolicyRefresher.
type RefresherOption func(*PolicyRefresher)

// WithBootstrapResult registers a callback for the first policy sync result.
func WithBootstrapResult(callback func(error)) RefresherOption {
	return func(p *PolicyRefresher) { p.OnBootstrap = callback }
}

// WithHarnessResync runs r beside the refresher (nil is a no-op).
func WithHarnessResync(r *harnessresync.Resyncer) RefresherOption {
	return func(p *PolicyRefresher) { p.HarnessResync = r }
}

// WithFirstPartyLifecycle wires a first-party lifecycle recorder into the
// refresher (nil is a no-op).
func WithFirstPartyLifecycle(recorder diagnostics.FirstPartyLifecycleRecorder) RefresherOption {
	return func(p *PolicyRefresher) { p.FirstPartyLifecycle = recorder }
}

// WithClaimedStateDir tells the refresher that its caller already holds the
// state directory through ClaimStateDir.
func WithClaimedStateDir() RefresherOption {
	return func(p *PolicyRefresher) { p.stateDirClaimed = true }
}
