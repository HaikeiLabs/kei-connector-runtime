package connectorruntime

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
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
		_, noQueue := os.Stat(filepath.Dir(inStateDir))
		_, noState := os.Stat(cfg.RuntimeStateDir)
		unused := errors.Is(noQueue, fs.ErrNotExist) && noState == nil
		if !unused && filepath.Clean(queues[0]) != inStateDir {
			queues = append(queues, inStateDir)
		}
	}
	return queues
}

// queueNotFound returns an error if path cannot be a queue of this
// configuration: a typo or a volume that is not mounted must not look like an
// empty queue. An instance that recorded nothing yet has its state directory.
func queueNotFound(cfg Config, path string, named bool) error {
	dir := filepath.Dir(path)
	if !named && cfg.RuntimeStateDir != "" && filepath.Clean(path) == keiruntime.HarnessAuditPath(cfg.RuntimeStateDir) {
		dir = cfg.RuntimeStateDir
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("the directory %s does not exist", dir)
	}
	if err != nil || !named {
		return nil // what cannot be read is reported when it is counted
	}
	for _, e := range entries {
		if e.Name() == filepath.Base(path) || strings.HasPrefix(e.Name(), filepath.Base(path)+".") {
			return nil
		}
	}
	return fmt.Errorf("%s has no such queue", dir)
}

// drainQueues sends all queues at the same time, prints what is left of each,
// and returns the exit code.
func drainQueues(cfg Config, queues []string, named bool, batchSize int, requestTimeout, limit time.Duration) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// serve may be running and is the only writer of the session map. With a
	// copy, the records of known sessions get the same trace as from serve.
	sessions, err := sessionid.Load(cfg.RuntimeStateDir, cfg.SessionMapTTL, time.Now)
	if err != nil {
		slog.Warn("runtime_session_map_unavailable", "dir", cfg.RuntimeStateDir, "error", err,
			"hint", "audit records ship without trace session IDs")
	}
	left := make([]keiruntime.QueueLeft, len(queues))
	var wg sync.WaitGroup
	for i, path := range queues {
		if err := queueNotFound(cfg, path, named); err != nil {
			left[i] = keiruntime.QueueLeft{Path: path, Unknown: true, Err: fmt.Errorf("queue not found: %w", err)}
			continue
		}
		c := newCollector(cfg, path, batchSize, requestTimeout)
		var features keiruntime.CatalogFeatures
		var installation atomic.Pointer[string]
		c.Owner = newQueueOwner(cfg, path, func(id *RuntimeIdentity) {
			features.Set(id.ContractFeatures)
			installation.Store(&id.ID)
		})
		c.EnableTraceStamping(keiruntime.NewTraceStamper(sessions, &features, keiruntime.WithInstallationSource(func() string {
			if id := installation.Load(); id != nil {
				return *id
			}
			return ""
		})))
		keiruntime.WithCatalogFeatures(&features)(c)
		wg.Go(func() { left[i] = c.Drain(ctx, limit) })
	}
	wg.Wait()
	return printLeft(os.Stdout, left)
}

// Exit codes of collector --drain. They are its own: in runtime heartbeat, 3 is
// a revoked credential.
const (
	drainExitEmpty   = 0
	drainExitLeft    = 1 // this run left records, or cannot tell
	drainExitEarlier = 3 // only earlier runs did
)

func printLeft(w io.Writer, queues []keiruntime.QueueLeft) int {
	code := drainExitEmpty
	for _, q := range queues {
		switch {
		case q.Unknown:
			_, _ = fmt.Fprintf(w, "%s: number of records left unknown: %v\n", q.Path, q.Err)
		case q.NoQueue:
			_, _ = fmt.Fprintf(w, "%s: no queue here yet\n", q.Path)
		default:
			_, _ = fmt.Fprintf(w, "%s: %d records left\n", q.Path, q.Left())
		}
		if q.Queued > 0 {
			_, _ = fmt.Fprintf(w, "  %d not sent: %v\n", q.Queued, q.Err)
		}
		for _, reason := range slices.Sorted(maps.Keys(q.SetAside)) {
			_, _ = fmt.Fprintf(w, "  %d set aside in this run: %s\n", q.SetAside[reason], reason)
		}
		for _, reason := range slices.Sorted(maps.Keys(q.SetAsideEarlier)) {
			_, _ = fmt.Fprintf(w, "  %d set aside earlier: %s\n", q.SetAsideEarlier[reason], reason)
		}
		if q.NoCiphertext > 0 {
			_, _ = fmt.Fprintf(w, "  %d sent without their ciphertext, in this run or earlier\n", q.NoCiphertext)
		}
		if q.Busy && !q.Unknown {
			_, _ = fmt.Fprintln(w, "  counted without the queue's lock, so these numbers can be off by the records another process was moving")
		}
		switch {
		case q.Unknown || q.Left() > 0:
			code = drainExitLeft
		case code == drainExitEmpty && len(q.SetAsideEarlier) > 0:
			code = drainExitEarlier
		}
	}
	return code
}
