package runtime

import (
	"errors"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

type recordingFirstPartyLifecycle struct {
	heartbeats int
	stales     int
	drops      []int64
}

func (r *recordingFirstPartyLifecycle) RecordHeartbeatFailedLog() bool { r.heartbeats++; return true }
func (r *recordingFirstPartyLifecycle) RecordBundleStaleLog() bool     { r.stales++; return true }
func (r *recordingFirstPartyLifecycle) RecordTranscriptCaptureDropsLog(count int64) bool {
	r.drops = append(r.drops, count)
	return true
}

// The heartbeat loop ships exactly one heartbeat_failed record when a beat
// fails after a healthy one — a transition, not every failed beat. Repeated
// failures stay silent until the loop recovers and fails again.
func TestHeartbeatLoopShipsFirstPartyHeartbeatFailedOnTransition(t *testing.T) {
	lifecycle := &recordingFirstPartyLifecycle{}
	loop := &HeartbeatLoop{
		Client:              &scriptedHeartbeatClient{results: []error{errors.New("catalog unreachable")}},
		Token:               "test-token",
		Report:              HeartbeatReport{RuntimeVersion: "test", SchemaVersion: 2},
		Interval:            20 * time.Millisecond,
		Now:                 time.Now,
		Jitter:              func(d time.Duration) time.Duration { return d },
		FirstPartyLifecycle: lifecycle,
	}
	failure := &HeartbeatFailure{Outcome: HeartbeatCatalogUnreachable, Wrapped: errors.New("catalog unreachable")}
	// Beat 1 healthy, beat 2 fails (transition), beat 3 still failing,
	// beat 4 recovers, beat 5 fails (transition again).
	for _, beat := range []*HeartbeatFailure{nil, failure, failure, nil, failure} {
		loop.Record(beat, time.Second)
	}
	if lifecycle.heartbeats != 2 {
		t.Fatalf("heartbeat_failed records = %d, want 2 (one per OK-to-failed transition)", lifecycle.heartbeats)
	}
}

// A loop without a first-party lifecycle recorder is untouched.
func TestHeartbeatLoopWithoutFirstPartyLifecycle(t *testing.T) {
	loop := &HeartbeatLoop{
		Client:   &scriptedHeartbeatClient{results: []error{errors.New("catalog unreachable")}},
		Token:    "test-token",
		Report:   HeartbeatReport{RuntimeVersion: "test", SchemaVersion: 2},
		Interval: 20 * time.Millisecond,
		Now:      time.Now,
		Jitter:   func(d time.Duration) time.Duration { return d },
	}
	failure := &HeartbeatFailure{Outcome: HeartbeatCatalogUnreachable, Wrapped: errors.New("catalog unreachable")}
	for _, beat := range []*HeartbeatFailure{nil, failure, failure} {
		loop.Record(beat, time.Second)
	}
}

// The policy refresher ships exactly one bundle_stale record when a failed
// sync leaves the store transitioning into stale_but_valid — not on every
// failing poll, and never when the store was already stale.
func TestPolicyRefresherShipsFirstPartyBundleStaleOnTransition(t *testing.T) {
	lifecycle := &recordingFirstPartyLifecycle{}
	r := &PolicyRefresher{FirstPartyLifecycle: lifecycle}
	r.recordFirstPartyBundleStale(policybundle.Active, policybundle.Stale)
	r.recordFirstPartyBundleStale(policybundle.Stale, policybundle.Stale)
	r.recordFirstPartyBundleStale(policybundle.Active, policybundle.Active)
	r.recordFirstPartyBundleStale(policybundle.Expired, policybundle.Stale)
	if lifecycle.stales != 2 {
		t.Fatalf("bundle_stale records = %d, want 2 (one per non-stale-to-stale transition)", lifecycle.stales)
	}

	quiet := &recordingFirstPartyLifecycle{}
	(&PolicyRefresher{}).recordFirstPartyBundleStale(policybundle.Active, policybundle.Stale)
	if quiet.stales != 0 {
		t.Fatalf("nil recorder recorded %d bundle_stale records", quiet.stales)
	}
}
