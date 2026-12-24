package connectorruntime

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

func runCollector(args []string) int {
	fs := flag.NewFlagSet("collector", flag.ContinueOnError)
	jsonlPath := fs.String("jsonl", "", "audit JSONL file path (default $KEI_PROXY_AUDIT, else $KEI_RUNTIME_STATE_DIR/audit/harness-tool.jsonl)")
	controlPlaneURL := fs.String("control-plane-url", "", "Kei control-plane URL (default $KEI_RUNTIME_CONTROL_PLANE_URL)")
	batchSize := fs.Int("batch-size", 100, "records per flush batch")
	timeout := fs.Int("timeout", 30, "control-plane request timeout in seconds")
	poll := fs.Bool("poll", false, "poll for new records until terminated")
	pollInterval := fs.Duration("poll-interval", time.Minute, "poll interval when --poll is enabled")
	drain := fs.Bool("drain", false, "send every queue before this machine or container goes away; print what is left; exit 1 if this run left records or cannot tell, 3 if only earlier runs did")
	drainTimeout := fs.Duration("drain-timeout", 20*time.Second, "how long --drain may take")
	flagUsage(fs, "kei-proxy collector [flags]")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 1
	}

	if *drain && (*poll || *drainTimeout <= 0) {
		fmt.Fprintln(os.Stderr, "Error: --drain needs a positive --drain-timeout and does not go with --poll")
		return 1
	}

	cfg := configFromEnv()
	queues, named := []string{*jsonlPath}, *jsonlPath != ""
	if !named {
		queues = auditQueues(cfg)
		*jsonlPath = keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir)
	}
	if *controlPlaneURL != "" {
		if cfg.usesPlaceholder() {
			fmt.Fprintln(os.Stderr, "Error: --control-plane-url is not available with an OpenShell placeholder; set KEI_RUNTIME_CONTROL_PLANE_URL")
			return 1
		}
		cfg.RuntimeControlPlaneURL = *controlPlaneURL
	}
	if *jsonlPath == "" {
		fmt.Fprintln(os.Stderr, "Error: --jsonl, KEI_PROXY_AUDIT, or KEI_RUNTIME_STATE_DIR is required")
		return 1
	}
	if !cfg.IsRuntime() {
		fmt.Fprintln(os.Stderr, "Error: invalid collector configuration: KEI_RUNTIME_TOKEN is required")
		return 1
	}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: invalid collector configuration: %v\n", err)
		return 1
	}
	if *poll {
		_, done := useLogFile(os.Stderr)
		defer done()
	}

	requestTimeout := time.Duration(*timeout) * time.Second
	if *drain {
		return drainQueues(cfg, queues, named, *batchSize, requestTimeout, *drainTimeout)
	}
	collector := newCollector(cfg, *jsonlPath, *batchSize, requestTimeout)
	var features keiruntime.CatalogFeatures
	keiruntime.WithCatalogFeatures(&features)(collector)
	collector.Owner = newQueueOwner(cfg, *jsonlPath, func(id *RuntimeIdentity) { features.Set(id.ContractFeatures) })
	collector.Owner.AskBeforeEverySend()
	if *poll {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		if err := collector.RunPolling(ctx, *pollInterval); err != nil && !errors.Is(err, context.Canceled) {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			return 1
		}
		return 0
	}

	sent, err := collector.Run(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(os.Stdout, "flushed %d records\n", sent)
	return 0
}

func newCollector(cfg Config, path string, batchSize int, requestTimeout time.Duration) *keiruntime.Collector {
	c := keiruntime.NewCollector(path, keiruntime.NewABACFlushClientFromConfig(cfg, requestTimeout), batchSize)
	c.LifecycleClient = keiruntime.NewLifecycleFlushClientFromConfig(cfg, requestTimeout)
	c.HarnessToolClient = keiruntime.NewHarnessToolFlushClientFromConfig(cfg, requestTimeout)
	c.HarnessAuditClient = keiruntime.NewHarnessAuditFlushClientFromConfig(cfg, requestTimeout)
	c.CredentialClient = keiruntime.NewCredentialFlushClientFromConfig(cfg, requestTimeout)
	return c
}
