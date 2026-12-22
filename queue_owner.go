package connectorruntime

import (
	"context"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// recordQueueOwner keeps the installation of an old audit queue before a
// command replaces the policy that names it.
func recordQueueOwner(cfg Config) {
	keiruntime.RecordQueueOwner(keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir), cfg.RuntimeStateDir)
}

// newQueueOwner ties the audit queue at auditPath to the installation of cfg's
// credential, which it asks the control plane for before the first send.
func newQueueOwner(ctx context.Context, cfg Config, auditPath string) *keiruntime.QueueOwner {
	return keiruntime.NewQueueOwner(auditPath, cfg.RuntimeStateDir, func() (*keiruntime.Identity, error) {
		id, err := NewRuntimeClient(cfg.RuntimeControlPlaneURL, 10*time.Second).WhoAmI(ctx, cfg.RuntimeToken)
		if err != nil {
			return nil, err
		}
		return identityFromRoot(id), nil
	})
}
