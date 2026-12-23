package connectorruntime

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// auditQueues lists the queues of this configuration: the configured one, and
// the default one in the state directory, which processes without
// KEI_PROXY_AUDIT write to.
func auditQueues(cfg Config) []string {
	queues := []string{keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir)}
	if cfg.RuntimeStateDir != "" {
		inStateDir := keiruntime.HarnessAuditPath(cfg.RuntimeStateDir)
		if _, err := os.Stat(filepath.Dir(inStateDir)); err == nil && filepath.Clean(queues[0]) != inStateDir {
			queues = append(queues, inStateDir)
		}
	}
	return queues
}

// drainQueues sends all queues at the same time, prints what is left of each,
// and returns the exit code: 1 if anything is left.
func drainQueues(cfg Config, queues []string, batchSize int, requestTimeout, limit time.Duration) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// serve may be running and is the only writer of the session map. With a
	// copy, the records of known sessions get the same trace as from serve.
	sessions, err := sessionid.Load(cfg.RuntimeStateDir, cfg.SessionMapTTL, time.Now)
	if err != nil {
		slog.Warn("runtime_session_map_unavailable", "dir", cfg.RuntimeStateDir, "error", err,
			"hint", "audit records ship without trace session IDs")
	}
	askCtx, cancel := context.WithTimeout(ctx, limit*3/4) // whoami does not end with a try
	defer cancel()
	left := make([]keiruntime.QueueLeft, len(queues))
	var wg sync.WaitGroup
	for i, path := range queues {
		c := newCollector(cfg, path, batchSize, requestTimeout)
		var features keiruntime.CatalogFeatures
		var installation atomic.Pointer[string]
		c.Owner = keiruntime.NewQueueOwner(path, cfg.RuntimeStateDir, func() (*keiruntime.Identity, error) {
			id, err := NewRuntimeClient(cfg.RuntimeControlPlaneURL, 10*time.Second).WhoAmI(askCtx, cfg.RuntimeToken)
			if err != nil {
				return nil, err
			}
			features.Set(id.ContractFeatures)
			installation.Store(&id.ID)
			return identityFromRoot(id), nil
		})
		c.EnableTraceStamping(keiruntime.NewTraceStamper(sessions, &features, keiruntime.WithInstallationSource(func() string {
			if id := installation.Load(); id != nil {
				return *id
			}
			return ""
		})))
		wg.Go(func() { left[i] = c.Drain(ctx, limit) })
	}
	wg.Wait()
	if !printLeft(os.Stdout, left) {
		return 1
	}
	return 0
}

// printLeft reports whether every queue is known to be empty.
func printLeft(w io.Writer, queues []keiruntime.QueueLeft) (empty bool) {
	empty = true
	for _, q := range queues {
		empty = empty && q.Total() == 0 && q.Err == nil
		_, _ = fmt.Fprintf(w, "%s: %d records left\n", q.Path, q.Total())
		if q.Queued > 0 || q.Err != nil {
			_, _ = fmt.Fprintf(w, "  %d not sent: %v\n", q.Queued, q.Err)
		}
		for _, reason := range slices.Sorted(maps.Keys(q.Unsent)) {
			_, _ = fmt.Fprintf(w, "  %d in .unsent: %s\n", q.Unsent[reason], reason)
		}
		if q.SetAside > 0 {
			_, _ = fmt.Fprintf(w, "  %d set aside: they belong to another installation\n", q.SetAside)
		}
		if q.Busy {
			_, _ = fmt.Fprintln(w, "  another process held the queue's lock, so these numbers can be off by the records it was moving")
		}
	}
	return empty
}
