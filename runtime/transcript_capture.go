package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

const TranscriptCaptureRecordSchema = "kei.transcript-capture/v1"

var (
	ErrTranscriptSigningKeyUnavailable = errors.New("transcript capture signing key unavailable")
	ErrTranscriptCaptureUnavailable    = errors.New("transcript capture configuration unavailable")
	ErrTranscriptCaptureDisabled       = errors.New("transcript capture is not enabled")
	ErrTranscriptCaptureStale          = errors.New("transcript capture configuration is stale")
	ErrTranscriptCaptureLeaseLimit     = errors.New("transcript capture in-flight lease limit reached")
)

type TranscriptCaptureState string

const (
	TranscriptCaptureUnknown  TranscriptCaptureState = "unknown"
	TranscriptCaptureDisabled TranscriptCaptureState = "disabled"
	TranscriptCaptureEnabled  TranscriptCaptureState = "enabled"
	TranscriptCapturePurging  TranscriptCaptureState = "purging"
)

// TranscriptCaptureConfig is the runtime's validated, expiring snapshot. Epoch
// is monotonic; expiry and deletion are admission fences, not hints.
type TranscriptCaptureConfig struct {
	State     TranscriptCaptureState `json:"state"`
	Epoch     uint64                 `json:"epoch"`
	ExpiresAt time.Time              `json:"expires_at"`
}

// TranscriptCaptureBacklog deletes records older than the accepted epoch and
// records covered by a deletion fence. For disabled or purging state it must
// discard all queued records through the supplied epoch and advance local
// cursors; stale records must never be retried under a later epoch.
// Implementations must make deletion durable before returning nil.
type TranscriptCaptureBacklog interface {
	DiscardStaleTranscriptCapture(context.Context, TranscriptCaptureConfig) error
}

// EmptyTranscriptCaptureBacklog is only for runtime builds that have no
// transcript source or local transcript spool. Replace it when that pipeline
// is introduced; it must not be used as a substitute for real cleanup.
type EmptyTranscriptCaptureBacklog struct{}

func (EmptyTranscriptCaptureBacklog) DiscardStaleTranscriptCapture(context.Context, TranscriptCaptureConfig) error {
	return nil
}

type TranscriptCaptureSpool interface {
	AppendTranscriptCapture(context.Context, []byte) error
}

type TranscriptCaptureRedactor interface {
	RedactTranscript(context.Context, []byte) (redacted []byte, version string, err error)
}

type TranscriptCaptureRecord struct {
	Schema           string          `json:"schema"`
	Epoch            uint64          `json:"epoch"`
	CapturedAt       time.Time       `json:"captured_at"`
	RedactionVersion string          `json:"redaction_version"`
	Payload          json.RawMessage `json:"payload"`
}

// TranscriptCaptureAdmission is the minimal per-session snapshot required to
// admit capture. A session cannot silently adopt a newer epoch mid-flight.
type TranscriptCaptureAdmission struct {
	State     TranscriptCaptureState
	Epoch     uint64
	ExpiresAt time.Time
}

type TranscriptCaptureCoordinator struct {
	mu                         sync.Mutex
	config                     TranscriptCaptureConfig
	maxInFlight                int
	inFlight                   int
	now                        func() time.Time
	AppendLifecycle            func(LifecycleEvent) error
	SigningKeyAvailable        func() bool
	signingKeyUnavailableDrops uint64
}

func NewTranscriptCaptureCoordinator(maxInFlight int) *TranscriptCaptureCoordinator {
	if maxInFlight <= 0 {
		maxInFlight = 1
	}
	return &TranscriptCaptureCoordinator{config: TranscriptCaptureConfig{State: TranscriptCaptureUnknown}, maxInFlight: maxInFlight, now: time.Now}
}

// Snapshot returns the currently admitted config, including unknown when no
// authoritative snapshot has yet been applied.
// SetSigningKeyAvailability attaches the runtime installation-key health
// check. Enabled capture is fenced until its signing key is registered.
func (c *TranscriptCaptureCoordinator) SetSigningKeyAvailability(available func() bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.SigningKeyAvailable = available
}

// SigningKeyUnavailableDrops reports enabled capture attempts rejected because
// no healthy registered installation signing key is available.
func (c *TranscriptCaptureCoordinator) SigningKeyUnavailableDrops() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.signingKeyUnavailableDrops
}

func (c *TranscriptCaptureCoordinator) Snapshot() TranscriptCaptureConfig {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.config
}

// ApplyConfig rejects malformed/backward snapshots. Stale cleanup and the
// config transition occur under the same coordinator lock, so no new append can
// cross the cleanup fence.
func (c *TranscriptCaptureCoordinator) ApplyConfig(ctx context.Context, cfg TranscriptCaptureConfig, backlog TranscriptCaptureBacklog) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cfg.State != TranscriptCaptureEnabled && cfg.State != TranscriptCaptureDisabled && cfg.State != TranscriptCapturePurging {
		c.setUnknownLocked()
		return ErrTranscriptCaptureUnavailable
	}
	if cfg.Epoch == 0 || cfg.ExpiresAt.IsZero() {
		c.setUnknownLocked()
		return ErrTranscriptCaptureUnavailable
	}
	if c.config.Epoch > cfg.Epoch {
		return ErrTranscriptCaptureStale
	}
	if cfg.State == TranscriptCaptureEnabled && c.SigningKeyAvailable != nil && !c.SigningKeyAvailable() {
		c.signingKeyUnavailableDrops++
		c.emitSigningKeyUnavailableLocked()
		c.setUnknownLocked()
		return ErrTranscriptSigningKeyUnavailable
	}
	if !cfg.ExpiresAt.After(c.now()) {
		c.setUnknownLocked()
		return ErrTranscriptCaptureStale
	}
	if backlog == nil {
		c.setUnknownLocked()
		return ErrTranscriptCaptureUnavailable
	}
	if err := backlog.DiscardStaleTranscriptCapture(ctx, cfg); err != nil {
		c.setUnknownLocked()
		return fmt.Errorf("discard stale transcript backlog: %w", err)
	}
	c.config = cfg
	c.emitLifecycleLocked(cfg)
	return nil
}

// AdmitSession snapshots a fresh config for session-state admission. Capture
// must present this snapshot, so stale sessions cannot cross an epoch change.
func (c *TranscriptCaptureCoordinator) AdmitSession() (TranscriptCaptureAdmission, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch c.config.State {
	case TranscriptCaptureEnabled:
	case TranscriptCaptureDisabled, TranscriptCapturePurging:
		return TranscriptCaptureAdmission{}, ErrTranscriptCaptureDisabled
	default:
		return TranscriptCaptureAdmission{}, ErrTranscriptCaptureUnavailable
	}
	if c.SigningKeyAvailable != nil && !c.SigningKeyAvailable() {
		c.signingKeyUnavailableDrops++
		c.emitSigningKeyUnavailableLocked()
		c.setUnknownLocked()
		return TranscriptCaptureAdmission{}, ErrTranscriptSigningKeyUnavailable
	}
	if !c.config.ExpiresAt.After(c.now()) {
		c.setUnknownLocked()
		return TranscriptCaptureAdmission{}, ErrTranscriptCaptureStale
	}
	return TranscriptCaptureAdmission{State: c.config.State, Epoch: c.config.Epoch, ExpiresAt: c.config.ExpiresAt}, nil
}

// Capture redacts before serializing and appending. The coordinator lock covers
// the append, making disable/purge application mutually exclusive with it. The
// lease is bounded by the snapshot expiry and the configured concurrency cap.
func (c *TranscriptCaptureCoordinator) Capture(ctx context.Context, admission TranscriptCaptureAdmission, payload []byte, redactor TranscriptCaptureRedactor, spool TranscriptCaptureSpool) error {
	if redactor == nil || spool == nil {
		return ErrTranscriptCaptureUnavailable
	}
	c.mu.Lock()
	if c.config.State == TranscriptCaptureDisabled || c.config.State == TranscriptCapturePurging {
		c.mu.Unlock()
		return ErrTranscriptCaptureDisabled
	}
	if c.config.State != TranscriptCaptureEnabled || admission.State != TranscriptCaptureEnabled {
		c.mu.Unlock()
		return ErrTranscriptCaptureUnavailable
	}
	if !c.config.ExpiresAt.After(c.now()) {
		c.setUnknownLocked()
		c.mu.Unlock()
		return ErrTranscriptCaptureStale
	}
	if c.inFlight >= c.maxInFlight {
		c.mu.Unlock()
		return ErrTranscriptCaptureLeaseLimit
	}
	if admission.Epoch != c.config.Epoch || !admission.ExpiresAt.Equal(c.config.ExpiresAt) {
		c.mu.Unlock()
		return ErrTranscriptCaptureStale
	}
	leaseEpoch, leaseExpiry := admission.Epoch, admission.ExpiresAt
	c.inFlight++
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.inFlight--
		c.mu.Unlock()
	}()

	redacted, redactionVersion, err := redactor.RedactTranscript(ctx, payload)
	if err != nil {
		return fmt.Errorf("redact transcript before spool: %w", err)
	}
	if redactionVersion == "" {
		return errors.New("redact transcript before spool: missing redaction version")
	}
	if !json.Valid(redacted) {
		return errors.New("redact transcript before spool: invalid JSON")
	}
	record, err := json.Marshal(TranscriptCaptureRecord{
		Schema: TranscriptCaptureRecordSchema, Epoch: leaseEpoch,
		CapturedAt: c.now().UTC(), RedactionVersion: redactionVersion, Payload: redacted,
	})
	if err != nil {
		return fmt.Errorf("encode transcript capture record: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.config.State != TranscriptCaptureEnabled || c.config.Epoch != leaseEpoch || !leaseExpiry.After(c.now()) || !c.config.ExpiresAt.After(c.now()) {
		return ErrTranscriptCaptureStale
	}
	if c.SigningKeyAvailable != nil && !c.SigningKeyAvailable() {
		c.signingKeyUnavailableDrops++
		c.emitSigningKeyUnavailableLocked()
		return ErrTranscriptSigningKeyUnavailable
	}
	return spool.AppendTranscriptCapture(ctx, record)
}

func (c *TranscriptCaptureCoordinator) emitSigningKeyUnavailableLocked() {
	c.config = TranscriptCaptureConfig{State: TranscriptCaptureUnknown}
	if c.AppendLifecycle == nil {
		return
	}
	_ = c.AppendLifecycle(LifecycleEvent{
		EventClass: EventClassLifecycle, SchemaVersion: 1,
		EventType: "transcript_capture_signing_key_unavailable", Outcome: HeartbeatCatalogRejected,
		ObservedAt: c.now().UTC(),
		Attrs:      map[string]string{"drop_count": fmt.Sprintf("%d", c.signingKeyUnavailableDrops)},
	})
}

func (c *TranscriptCaptureCoordinator) emitLifecycleLocked(cfg TranscriptCaptureConfig) {
	if c.AppendLifecycle == nil {
		return
	}
	_ = c.AppendLifecycle(LifecycleEvent{
		EventClass: EventClassLifecycle, SchemaVersion: 1,
		EventType: "transcript_capture_config", Outcome: HeartbeatOK,
		ObservedAt: c.now().UTC(),
		Attrs:      map[string]string{"state": string(cfg.State), "epoch": fmt.Sprintf("%d", cfg.Epoch)},
	})
}

func (c *TranscriptCaptureCoordinator) setUnknownLocked() {
	if c.config.State == TranscriptCaptureUnknown && c.config.Epoch == 0 {
		return
	}
	c.config = TranscriptCaptureConfig{State: TranscriptCaptureUnknown}
	c.emitLifecycleLocked(c.config)
}

// CommitCapture runs a durable handoff while holding the coordinator's epoch
// lock. A purge or disable either precedes the handoff (and rejects it) or
// follows it, so sealed backlog entries cannot cross a completed fence.
func (c *TranscriptCaptureCoordinator) CommitCapture(epoch uint64, commit func() error) error {
	if c == nil || commit == nil || epoch == 0 {
		return ErrTranscriptCaptureUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.config.State != TranscriptCaptureEnabled || c.config.Epoch != epoch || !c.config.ExpiresAt.After(c.now()) {
		return ErrTranscriptCaptureStale
	}
	if c.SigningKeyAvailable != nil && !c.SigningKeyAvailable() {
		return ErrTranscriptSigningKeyUnavailable
	}
	return commit()
}

func (c *TranscriptCaptureCoordinator) fenceUnknown() {
	c.mu.Lock()
	c.setUnknownLocked()
	c.mu.Unlock()
}
