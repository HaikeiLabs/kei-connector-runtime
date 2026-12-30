package connectorruntime

import (
	"context"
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

// drainTranscriptSources alternates bounded source processing and uploader
// flushes until no work advances or the current worker-cycle budget is spent.
func drainTranscriptSources(ctx context.Context, source *transcript.PushSource, backlog *transcript.DurableBacklog, process func(string) error, flush func() error) (bool, error) {
	if source == nil || backlog == nil || process == nil || flush == nil {
		return false, errors.New("transcript drain dependencies are incomplete")
	}
	deadline := time.Now().Add(transcriptWorkerDrainBudget)
	attempts := 0
	for round := 0; round < transcriptWorkerMaxDrainRounds && attempts < transcriptWorkerMaxRunAttempts; round++ {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		if time.Now().After(deadline) {
			return true, nil
		}
		runs, err := source.PendingRunIDs()
		if err != nil {
			return false, err
		}
		queued, overCap, err := backlog.SealedQueueState()
		if err != nil {
			return false, err
		}
		if len(runs) == 0 && queued == 0 {
			return false, nil
		}
		if !(overCap && queued > 0) {
			for _, runID := range runs {
				if err := ctx.Err(); err != nil {
					return false, err
				}
				if time.Now().After(deadline) || attempts >= transcriptWorkerMaxRunAttempts {
					break
				}
				attempts++
				_ = process(runID)
				queued, overCap, err = backlog.SealedQueueState()
				if err != nil {
					return false, err
				}
				if overCap && queued > 0 {
					break // the single over-cap upload slot must drain before more sealing.
				}
			}
		}
		queuedBeforeFlush, _, err := backlog.SealedQueueState()
		if err != nil {
			return false, err
		}
		if err := flush(); err != nil {
			return false, err
		}
		queuedAfterFlush, _, err := backlog.SealedQueueState()
		if err != nil {
			return false, err
		}
		afterRuns, err := source.PendingRunIDs()
		if err != nil {
			return false, err
		}
		progress := len(afterRuns) < len(runs) || queuedAfterFlush < queuedBeforeFlush
		if !progress {
			return false, nil
		}
		if round+1 >= transcriptWorkerMaxDrainRounds || attempts >= transcriptWorkerMaxRunAttempts || time.Now().After(deadline) {
			return len(afterRuns) > 0 || queuedAfterFlush > 0, nil
		}
	}
	runs, err := source.PendingRunIDs()
	if err != nil {
		return false, err
	}
	queued, _, err := backlog.SealedQueueState()
	return len(runs) > 0 || queued > 0, err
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
				more, drainErr := drainTranscriptSources(drainCtx, source, backlog,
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
				if more && ctx.Err() == nil {
					retryDrainSoon = true
				}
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
