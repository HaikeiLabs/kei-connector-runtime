package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

type transcriptCaptureTestRedactor func(context.Context, []byte) ([]byte, string, error)

func (f transcriptCaptureTestRedactor) RedactTranscript(ctx context.Context, in []byte) ([]byte, string, error) {
	return f(ctx, in)
}

type transcriptCaptureTestSpool struct {
	mu      sync.Mutex
	records [][]byte
	entered chan struct{}
	release chan struct{}
}

func (s *transcriptCaptureTestSpool) AppendTranscriptCapture(_ context.Context, record []byte) error {
	if s.entered != nil {
		s.entered <- struct{}{}
		<-s.release
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, append([]byte(nil), record...))
	return nil
}

type transcriptCaptureTestBacklog struct {
	configs []TranscriptCaptureConfig
	err     error
}

func (b *transcriptCaptureTestBacklog) DiscardStaleTranscriptCapture(_ context.Context, cfg TranscriptCaptureConfig) error {
	b.configs = append(b.configs, cfg)
	return b.err
}

func TestTranscriptCaptureFailsClosedUntilFreshEnabledConfig(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(2)
	spool := &transcriptCaptureTestSpool{}
	redactor := transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) { return in, "test-redactor-v1", nil })
	if err := coordinator.Capture(context.Background(), TranscriptCaptureAdmission{}, []byte(`{"raw":true}`), redactor, spool); !errors.Is(err, ErrTranscriptCaptureUnavailable) {
		t.Fatalf("capture without config = %v, want unavailable", err)
	}

	backlog := &transcriptCaptureTestBacklog{}
	cfg := TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 7, ExpiresAt: time.Now().Add(time.Minute)}
	if err := coordinator.ApplyConfig(context.Background(), cfg, backlog); err != nil {
		t.Fatal(err)
	}
	if len(backlog.configs) != 1 || backlog.configs[0].Epoch != 7 {
		t.Fatalf("backlog cleanup configs = %+v", backlog.configs)
	}
	admission, err := coordinator.AdmitSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Capture(context.Background(), admission, []byte(`{"raw":true}`), redactor, spool); err != nil {
		t.Fatal(err)
	}
	var got TranscriptCaptureRecord
	if err := json.Unmarshal(spool.records[0], &got); err != nil {
		t.Fatal(err)
	}
	if got.Schema != TranscriptCaptureRecordSchema || got.Epoch != 7 {
		t.Fatalf("record schema/epoch = %q/%d", got.Schema, got.Epoch)
	}
}

func TestTranscriptCaptureRedactsBeforeSpooling(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	spool := &transcriptCaptureTestSpool{}
	redactor := transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) {
		return []byte(strings.ReplaceAll(string(in), "secret", "[REDACTED]")), "test-redactor-v1", nil
	})
	admission, err := coordinator.AdmitSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := coordinator.Capture(context.Background(), admission, []byte(`{"text":"secret"}`), redactor, spool); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(spool.records[0]), "secret") || !strings.Contains(string(spool.records[0]), "[REDACTED]") {
		t.Fatalf("spool record violates redaction gate: %s", spool.records[0])
	}
	var record TranscriptCaptureRecord
	if err := json.Unmarshal(spool.records[0], &record); err != nil {
		t.Fatal(err)
	}
	if record.RedactionVersion != "test-redactor-v1" {
		t.Fatalf("redaction version = %q", record.RedactionVersion)
	}
}

func TestTranscriptCaptureRejectsMissingRedactionVersionBeforeSpool(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 3, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	admission, err := coordinator.AdmitSession()
	if err != nil {
		t.Fatal(err)
	}
	spool := &transcriptCaptureTestSpool{}
	redactor := transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) { return in, "", nil })
	if err := coordinator.Capture(context.Background(), admission, []byte(`{}`), redactor, spool); err == nil {
		t.Fatal("capture without redaction version unexpectedly succeeded")
	}
	if len(spool.records) != 0 {
		t.Fatalf("unversioned record reached spool: %d records", len(spool.records))
	}
}

func TestHeartbeatTranscriptCaptureFeatureWireNames(t *testing.T) {
	var response HeartbeatResponse
	if err := json.Unmarshal([]byte(`{"features":{"transcript_capture":{"state":"purging","capture_epoch":42,"retention_days":90,"recipients_etag":"r1"}}}`), &response); err != nil {
		t.Fatal(err)
	}
	feature := response.Features.TranscriptCapture
	if feature.State != TranscriptCapturePurging || feature.CaptureEpoch != 42 || feature.RetentionDays != 90 || feature.RecipientsETag != "r1" {
		t.Fatalf("decoded transcript feature = %+v", feature)
	}
}

func TestTranscriptCaptureExpiredConfigFailsClosed(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	now := time.Now()
	coordinator.now = func() time.Time { return now }
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 4, ExpiresAt: now.Add(time.Second)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Second)
	if _, err := coordinator.AdmitSession(); !errors.Is(err, ErrTranscriptCaptureStale) {
		t.Fatalf("admission after expiry = %v, want stale", err)
	}
	if got := coordinator.Snapshot().State; got != TranscriptCaptureUnknown {
		t.Fatalf("state after expiry = %q, want unknown", got)
	}
}

func TestTranscriptCaptureRejectsStaleEpochAndDeletesBacklogOnFence(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	backlog := &transcriptCaptureTestBacklog{}
	fresh := TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 5, ExpiresAt: time.Now().Add(time.Minute)}
	if err := coordinator.ApplyConfig(context.Background(), fresh, backlog); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 4, ExpiresAt: time.Now().Add(time.Minute)}, backlog); !errors.Is(err, ErrTranscriptCaptureStale) {
		t.Fatalf("backward epoch update = %v, want stale", err)
	}
	purging := TranscriptCaptureConfig{State: TranscriptCapturePurging, Epoch: 6, ExpiresAt: time.Now().Add(time.Minute)}
	if err := coordinator.ApplyConfig(context.Background(), purging, backlog); err != nil {
		t.Fatal(err)
	}
	if coordinator.Snapshot() != purging {
		t.Fatalf("snapshot = %+v, want deletion fence %+v", coordinator.Snapshot(), purging)
	}
	if err := coordinator.Capture(context.Background(), TranscriptCaptureAdmission{}, []byte(`{}`), transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) { return in, "test-redactor-v1", nil }), &transcriptCaptureTestSpool{}); !errors.Is(err, ErrTranscriptCaptureDisabled) {
		t.Fatalf("capture under deletion fence = %v", err)
	}
}

func TestTranscriptCaptureLeaseBoundAndEpochChangeInvalidatesInFlight(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 9, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	spool := &transcriptCaptureTestSpool{}
	started, continueRedaction := make(chan struct{}), make(chan struct{})
	redactor := transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) {
		close(started)
		<-continueRedaction
		return in, "test-redactor-v1", nil
	})
	admission, err := coordinator.AdmitSession()
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan error, 1)
	go func() { first <- coordinator.Capture(context.Background(), admission, []byte(`{}`), redactor, spool) }()
	<-started
	if err := coordinator.Capture(context.Background(), admission, []byte(`{}`), transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) { return in, "test-redactor-v1", nil }), spool); !errors.Is(err, ErrTranscriptCaptureLeaseLimit) {
		t.Fatalf("second admission = %v, want lease limit", err)
	}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 10, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	close(continueRedaction)
	if err := <-first; !errors.Is(err, ErrTranscriptCaptureStale) {
		t.Fatalf("old in-flight lease = %v, want stale", err)
	}
	if len(spool.records) != 0 {
		t.Fatalf("stale in-flight record reached spool: %d records", len(spool.records))
	}
}

func TestTranscriptCaptureFinalFenceRejectsSigningKeyLoss(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	available := true
	coordinator.SetSigningKeyAvailability(func() bool { return available })
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 11, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	admission, err := coordinator.AdmitSession()
	if err != nil {
		t.Fatal(err)
	}
	spool := &transcriptCaptureTestSpool{}
	redactor := transcriptCaptureTestRedactor(func(_ context.Context, in []byte) ([]byte, string, error) {
		available = false
		return in, "test-redactor-v1", nil
	})
	if err := coordinator.Capture(context.Background(), admission, []byte(`{}`), redactor, spool); !errors.Is(err, ErrTranscriptSigningKeyUnavailable) {
		t.Fatalf("capture after signing-key loss = %v", err)
	}
	if len(spool.records) != 0 || coordinator.Snapshot().State != TranscriptCaptureUnknown || coordinator.SigningKeyUnavailableDrops() != 1 {
		t.Fatalf("signing-key final fence: records=%d state=%q drops=%d", len(spool.records), coordinator.Snapshot().State, coordinator.SigningKeyUnavailableDrops())
	}
}

func TestTranscriptCaptureConfigFailureFencesUnknown(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	var lifecycle []LifecycleEvent
	coordinator.AppendLifecycle = func(event LifecycleEvent) error {
		lifecycle = append(lifecycle, event)
		return nil
	}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 2, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureUnknown}, &transcriptCaptureTestBacklog{}); !errors.Is(err, ErrTranscriptCaptureUnavailable) {
		t.Fatalf("unknown config = %v", err)
	}
	if got := coordinator.Snapshot().State; got != TranscriptCaptureUnknown {
		t.Fatalf("state after unavailable config = %q, want unknown", got)
	}
	if len(lifecycle) != 2 || lifecycle[0].EventType != "transcript_capture_config" || lifecycle[1].Attrs["state"] != string(TranscriptCaptureUnknown) {
		t.Fatalf("lifecycle config evidence = %+v", lifecycle)
	}
}

func TestTranscriptCaptureFailsClosedAndCountsMissingSigningKey(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	coordinator.SetSigningKeyAvailability(func() bool { return false })
	cfg := TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 12, ExpiresAt: time.Now().Add(time.Minute)}
	if err := coordinator.ApplyConfig(context.Background(), cfg, &transcriptCaptureTestBacklog{}); !errors.Is(err, ErrTranscriptSigningKeyUnavailable) {
		t.Fatalf("enabled config without signing key = %v", err)
	}
	if coordinator.Snapshot().State != TranscriptCaptureUnknown || coordinator.SigningKeyUnavailableDrops() != 1 {
		t.Fatalf("capture state=%+v signing-key drops=%d", coordinator.Snapshot(), coordinator.SigningKeyUnavailableDrops())
	}
}

func TestHeartbeatAppliesTypedTranscriptConfigAndEpoch(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	backlog := &transcriptCaptureTestBacklog{}
	response := &HeartbeatResponse{Features: &HeartbeatFeatureBundle{TranscriptCapture: &TranscriptCaptureFeature{
		State: TranscriptCaptureEnabled, CaptureEpoch: 12, RetentionDays: 90, RecipientsETag: "etag-1",
	}}}
	client := &scriptedHeartbeatClient{results: []error{nil}, response: response}
	loop := testLoop(client, io.Discard)
	loop.TranscriptCaptureCoordinator = coordinator
	loop.TranscriptCaptureBacklog = backlog
	if failure := loop.Tick(context.Background()); failure != nil {
		t.Fatal(failure)
	}
	got := coordinator.Snapshot()
	if got.State != TranscriptCaptureEnabled || got.Epoch != 12 || !got.ExpiresAt.After(time.Now()) {
		t.Fatalf("heartbeat-refreshed config = %+v", got)
	}
	if len(backlog.configs) != 1 || backlog.configs[0].Epoch != 12 || backlog.configs[0].State != TranscriptCaptureEnabled {
		t.Fatalf("heartbeat stale cleanup = %+v", backlog.configs)
	}
}

func TestTranscriptCaptureCommitRechecksEpochAfterPurge(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	backlog := &transcriptCaptureTestBacklog{}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 1, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	committed := false
	if err := coordinator.CommitCapture(1, func() error { committed = true; return nil }); err != nil || !committed {
		t.Fatalf("current-epoch commit=%v committed=%v", err, committed)
	}
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCapturePurging, Epoch: 2, ExpiresAt: time.Now().Add(time.Hour)}, backlog); err != nil {
		t.Fatal(err)
	}
	committed = false
	if err := coordinator.CommitCapture(1, func() error { committed = true; return nil }); !errors.Is(err, ErrTranscriptCaptureStale) || committed {
		t.Fatalf("stale post-purge commit err=%v committed=%v", err, committed)
	}
}

func TestHeartbeatWithoutTranscriptFeatureFencesUnknown(t *testing.T) {
	coordinator := NewTranscriptCaptureCoordinator(1)
	if err := coordinator.ApplyConfig(context.Background(), TranscriptCaptureConfig{State: TranscriptCaptureEnabled, Epoch: 12, ExpiresAt: time.Now().Add(time.Minute)}, &transcriptCaptureTestBacklog{}); err != nil {
		t.Fatal(err)
	}
	loop := testLoop(&scriptedHeartbeatClient{results: []error{nil}}, io.Discard)
	loop.TranscriptCaptureCoordinator = coordinator
	if failure := loop.Tick(context.Background()); failure != nil {
		t.Fatal(failure)
	}
	if got := coordinator.Snapshot().State; got != TranscriptCaptureUnknown {
		t.Fatalf("state without feature = %q, want unknown", got)
	}
}
