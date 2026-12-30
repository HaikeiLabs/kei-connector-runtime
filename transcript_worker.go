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

const transcriptWorkerInterval = 30 * time.Second

// runTranscriptWorker is isolated from authorize. It only processes an SDK
// source under a fresh enabled heartbeat snapshot, registered signer, complete
// transcript-purpose key material, and collector-acknowledged canonical IDs.
func runTranscriptWorker(ctx context.Context, cfg Config, source *transcript.PushSource, backlog *transcript.DurableBacklog, coordinator *keiruntime.TranscriptCaptureCoordinator, canonical *keiruntime.CanonicalSessionRegistry, auditYield *keiruntime.AuditYieldGate, identity func() *keiruntime.Identity) error {
	if source == nil || backlog == nil || coordinator == nil || canonical == nil || auditYield == nil || identity == nil {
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
		if settings.Known && settings.Enabled {
			material, fetchErr := transcript.FetchTranscriptKeyMaterial(ctx, cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, client)
			if fetchErr != nil {
				slog.Warn("transcript key material unavailable; capture processing remains paused", "error", fetchErr)
			} else if current := identity(); current == nil || current.ID == "" || current.OrgID == "" || current.WorkspaceID == nil || *current.WorkspaceID == "" {
				slog.Warn("transcript capture identity unavailable; capture processing remains paused")
			} else if sealer, sealErr := NewTranscriptSealer(cfg.RuntimeStateDir, material.DigestKeyID, material.DigestKey); sealErr != nil {
				slog.Warn("registered transcript signer unavailable; capture processing remains paused", "error", sealErr)
			} else {
				runs, listErr := source.PendingRunIDs()
				if listErr != nil {
					slog.Warn("transcript SDK spool scan failed", "error", listErr)
				}
				for _, runID := range runs {
					if err := ctx.Err(); err != nil {
						return nil
					}
					pipeline := transcript.PushPipeline{
						Settings: func() transcript.EffectiveSettings {
							return transcript.SettingsFromHeartbeat(coordinator.Snapshot(), time.Now())
						},
						Canonical:  canonical,
						Sealer:     sealer,
						Binding:    seal.Binding{InstallationID: current.ID, OrgID: current.OrgID, WorkspaceID: *current.WorkspaceID},
						Recipients: material.Recipients,
					}
					if err := source.ProcessPushSource(ctx, runID, pipeline); err != nil {
						// A noncanonical session is expected to wait for an audit:flush
						// acknowledgement. No plaintext or key material is logged.
						slog.Debug("SDK transcript source not ready for sealing", "error", err)
					}
				}
			}
		}
		if err := uploader.Flush(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			slog.Warn("transcript upload pass failed; sealed backlog retained", "error", err)
		}
		timer := time.NewTimer(transcriptWorkerInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}
