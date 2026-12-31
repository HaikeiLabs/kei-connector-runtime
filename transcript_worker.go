package connectorruntime

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"time"

	transcript "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

const (
	transcriptWorkerInterval       = 30 * time.Second
	transcriptWorkerDrainBudget    = 20 * time.Second
	transcriptWorkerDrainRetry     = 100 * time.Millisecond
	transcriptWorkerMaxDrainRounds = 16
	transcriptWorkerMaxRunAttempts = 512
)

type transcriptDrainSweep struct {
	ContinuationID string
	Fingerprint    [32]byte
	PendingCount   int
	Attempted      int
}

// drainTranscriptSources alternates bounded source processing and uploader
// flushes. It persists bounded sweep state so blocked runs are retried quickly
// only until every run in the current stable pending list has been attempted.
func drainTranscriptSources(ctx context.Context, source *transcript.PushSource, backlog *transcript.DurableBacklog, sweep *transcriptDrainSweep, process func(string) error, flush func() error) (more bool, err error) {
	if source == nil || backlog == nil || sweep == nil || process == nil || flush == nil {
		return false, errors.New("transcript drain dependencies are incomplete")
	}
	deadline := time.Now().Add(transcriptWorkerDrainBudget)
	attempts := 0
	for round := 0; round < transcriptWorkerMaxDrainRounds && attempts < transcriptWorkerMaxRunAttempts; round++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		runs, err := source.PendingRunIDs()
		if err != nil {
			return false, err
		}
		resetTranscriptSweep(sweep, runs)
		queued, err := backlog.PendingSealedItems()
		if err != nil {
			return false, err
		}
		if len(runs) == 0 && queued == 0 {
			return false, nil
		}
		if time.Now().After(deadline) {
			queued, err := backlog.PendingSealedItems()
			return queued > 0 || sweep.Attempted < sweep.PendingCount, err
		}
		runs = rotateRunsFrom(runs, sweep.ContinuationID)
		if queued > 0 {
			before := queued
			if err := flush(); err != nil {
				return false, err
			}
			after, err := backlog.PendingSealedItems()
			if err != nil {
				return false, err
			}
			if after < before {
				continue
			}
			return false, nil
		}
		attemptedThisRound := 0
		capRejected := false
		for index, runID := range runs {
			if err := ctx.Err(); err != nil {
				return false, err
			}
			if time.Now().After(deadline) || attempts >= transcriptWorkerMaxRunAttempts || sweep.Attempted >= sweep.PendingCount {
				break
			}
			attempts++
			attemptedThisRound++
			sweep.Attempted++
			sweep.ContinuationID = runs[(index+1)%len(runs)]
			processErr := process(runID)
			if err := ctx.Err(); err != nil {
				return false, err
			}
			var capErr *transcript.BacklogCapError
			if errors.As(processErr, &capErr) {
				capRejected = true
				break // a cap rejection is the flush boundary; do not scan other runs.
			}
			queued, err = backlog.PendingSealedItems()
			if err != nil {
				return false, err
			}
			if queued > 0 {
				break // ship useful sealed work before another potentially slow source.
			}
		}
		queuedBeforeFlush, err := backlog.PendingSealedItems()
		if err != nil {
			return false, err
		}
		if queuedBeforeFlush > 0 || capRejected {
			if err := flush(); err != nil {
				return false, err
			}
		}
		queuedAfterFlush, err := backlog.PendingSealedItems()
		if err != nil {
			return false, err
		}
		afterRuns, err := source.PendingRunIDs()
		if err != nil {
			return false, err
		}
		beforeFingerprint := sweep.Fingerprint
		resetTranscriptSweep(sweep, afterRuns)
		setChanged := beforeFingerprint != sweep.Fingerprint
		progress := setChanged || len(afterRuns) < len(runs) || queuedAfterFlush < queuedBeforeFlush
		if time.Now().After(deadline) {
			return queuedAfterFlush > 0 || sweep.Attempted < sweep.PendingCount, nil
		}
		if sweep.Attempted >= sweep.PendingCount {
			return false, nil // a full no-progress sweep returns to the normal worker interval.
		}
		if attemptedThisRound == 0 || (!progress && capRejected) {
			return false, nil
		}
		if round+1 >= transcriptWorkerMaxDrainRounds || attempts >= transcriptWorkerMaxRunAttempts {
			return true, nil
		}
	}
	return sweep.Attempted < sweep.PendingCount, nil
}

func resetTranscriptSweep(sweep *transcriptDrainSweep, runs []string) {
	fingerprint := pendingRunFingerprint(runs)
	if sweep.Fingerprint == fingerprint && sweep.PendingCount == len(runs) {
		return
	}
	sweep.Fingerprint = fingerprint
	sweep.PendingCount = len(runs)
	sweep.Attempted = 0
}

func pendingRunFingerprint(runs []string) [32]byte {
	h := sha256.New()
	for _, runID := range runs {
		_, _ = h.Write([]byte(runID))
		_, _ = h.Write([]byte{0})
	}
	var fingerprint [32]byte
	copy(fingerprint[:], h.Sum(nil))
	return fingerprint
}

func rotateRunsFrom(runs []string, continuationID string) []string {
	if len(runs) < 2 || continuationID == "" {
		return runs
	}
	for i, runID := range runs {
		if runID == continuationID {
			return append(append([]string(nil), runs[i:]...), runs[:i]...)
		}
	}
	return runs // the continuation run disappeared; wrap safely at the current priority order.
}

func drainShouldRetrySoon(parent context.Context, more bool, err error) bool {
	if parent.Err() != nil || errors.Is(err, context.Canceled) {
		return false
	}
	return more || errors.Is(err, context.DeadlineExceeded)
}

// runTranscriptWorker is isolated from authorize. It only processes an SDK
// source under a fresh enabled heartbeat snapshot, registered signer, complete
// transcript-purpose key material, and collector-acknowledged canonical IDs.
func runTranscriptWorker(ctx context.Context, cfg Config, source *transcript.PushSource, backlog *transcript.DurableBacklog, coordinator *keiruntime.TranscriptCaptureCoordinator, canonical *keiruntime.CanonicalSessionRegistry, auditYield *keiruntime.AuditYieldGate, identity func() *keiruntime.Identity) error {
	if backlog == nil || coordinator == nil || canonical == nil || auditYield == nil || identity == nil {
		return errors.New("transcript worker dependencies are incomplete")
	}
	transport := transcript.HTTPUploadTransport{BaseURL: cfg.RuntimeControlPlaneURL, Token: cfg.RuntimeToken, Client: &http.Client{Timeout: 15 * time.Second}}
	uploader, err := transcript.NewHeartbeatUploader(backlog, transport, coordinator, canonical, auditYield)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 10 * time.Second}
	var sweep transcriptDrainSweep
	for {
		settings := transcript.SettingsFromHeartbeat(coordinator.Snapshot(), time.Now())
		drained := false
		retryDrainSoon := false
		if settings.Known && settings.Enabled && source != nil {
			material, fetchErr := transcript.FetchTranscriptKeyMaterial(ctx, cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, client)
			if fetchErr != nil {
				slog.Warn("transcript key material unavailable; capture processing remains paused", "error", fetchErr)
			} else if current := identity(); current == nil || current.ID == "" || current.OrgID == "" || current.WorkspaceID == nil || *current.WorkspaceID == "" {
				slog.Warn("transcript capture identity unavailable; capture processing remains paused")
			} else if sealer, sealErr := NewTranscriptSealer(cfg.RuntimeStateDir, material.DigestKeyID, material.DigestKey); sealErr != nil {
				slog.Warn("registered transcript signer unavailable; capture processing remains paused", "error", sealErr)
			} else {
				pipeline := transcript.PushPipeline{
					Settings: func() transcript.EffectiveSettings {
						return transcript.SettingsFromHeartbeat(coordinator.Snapshot(), time.Now())
					},
					Canonical:  canonical,
					Sealer:     sealer,
					Binding:    seal.Binding{InstallationID: current.ID, OrgID: current.OrgID, WorkspaceID: *current.WorkspaceID},
					Recipients: material.Recipients,
				}
				drained = true
				drainCtx, cancel := context.WithTimeout(ctx, transcriptWorkerDrainBudget)
				more, drainErr := drainTranscriptSources(drainCtx, source, backlog, &sweep,
					func(runID string) error {
						if err := source.ProcessPushSource(drainCtx, runID, pipeline); err != nil {
							slog.Debug("SDK transcript source not ready for sealing", "error", err)
							return err
						}
						return nil
					},
					func() error { return uploader.Flush(drainCtx) })
				cancel()
				if drainErr != nil {
					drained = false
					if !errors.Is(drainErr, context.Canceled) && !errors.Is(drainErr, context.DeadlineExceeded) {
						slog.Warn("transcript drain pass failed; durable sources and backlog retained", "error", drainErr)
					}
				}
				retryDrainSoon = drainShouldRetrySoon(ctx, more, drainErr)
			}
		}
		if !drained {
			if err := uploader.Flush(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				slog.Warn("transcript upload pass failed; sealed backlog retained", "error", err)
			}
		}
		wait := transcriptWorkerInterval
		if retryDrainSoon {
			wait = transcriptWorkerDrainRetry
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
