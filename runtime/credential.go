package runtime

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credentials"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/secrets"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/synckey"
)

// RunCredential provides credential management commands including sync.
// The sync command processes pending credential deliveries from the control plane,
// writes them to the configured external backend (Azure Key Vault or AWS Secrets Manager),
// and acknowledges the result.
func RunCredential(args []string, cfg CredentialConfig) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "credential requires a subcommand: sync")
		return 1
	}
	switch args[0] {
	case "sync":
		return runCredentialSync(args[1:], os.Stdout, os.Stderr, cfg)
	default:
		fmt.Fprintf(os.Stderr, "unknown credential command %q\n", args[0])
		return 1
	}
}

func runCredentialSync(args []string, stdout, stderr io.Writer, cfg CredentialConfig) int {
	flags := flag.NewFlagSet("credential sync", flag.ContinueOnError)
	flags.SetOutput(stderr)
	timeout := flags.Duration("timeout", 30*time.Second, "control-plane request timeout")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 || *timeout <= 0 {
		fmt.Fprintln(stderr, "credential sync accepts no positional arguments and requires a positive --timeout")
		return 2
	}

	// Validate runtime configuration
	if !cfg.IsRuntime() {
		fmt.Fprintln(stderr, "credential sync requires KEI_RUNTIME_TOKEN to be set")
		return 1
	}
	if cfg.ControlPlaneURL() == "" {
		fmt.Fprintln(stderr, "credential sync requires KEI_RUNTIME_CONTROL_PLANE_URL to be set")
		return 1
	}
	key, err := synckey.Resolve(cfg.SyncPrivateKey(), cfg.SyncPrivateKeyFile(), stderr)
	if err != nil {
		fmt.Fprintf(stderr, "credential sync failed: %v\n", err)
		return 1
	}
	if cfg.SyncKeyID() == "" || key == "" {
		fmt.Fprintf(stderr, "credential sync requires KEI_CREDENTIAL_SYNC_KEY_ID and %s (or the deprecated %s)\n", synckey.EnvFile, synckey.EnvKey)
		return 1
	}

	// Create secret store (for backend operations)
	store, err := secrets.NewStoreFromEnv()
	if err != nil {
		fmt.Fprintf(stderr, "credential sync failed: create secret store: %v\n", err)
		return 1
	}

	// Run the sync
	runtimeClient := NewRuntimeClient(cfg.ControlPlaneURL(), *timeout)
	syncConfig := credentials.Config{
		ControlPlaneURL: cfg.ControlPlaneURL(),
		RuntimeToken:    cfg.Token(),
		KeyID:           cfg.SyncKeyID(),
		PrivateKey:      key,
		Timeout:         *timeout,
		SecretsBackend:  secrets.ConfiguredBackendName(),
		Warnings:        stderr,
	}
	output, err := credentials.Sync(context.Background(), syncConfig, store, func(ctx context.Context) (string, error) {
		identity, err := runtimeClient.WhoAmI(ctx, cfg.Token())
		if err != nil {
			return "", err
		}
		return identity.ID, nil
	})
	if err != nil {
		fmt.Fprintf(stderr, "credential sync failed: %v\n", err)
		return 1
	}

	// Resolve external credential refs (HAI-1000): check each ref the catalog
	// lists exists in the configured store and record it for activation and
	// release. A failure here leaves the index as it was and does not fail
	// the delivery sync.
	external, err := credentials.ResolveExternalRefs(context.Background(), syncConfig, store)
	if err != nil {
		fmt.Fprintf(stderr, "warning: resolve external credential refs: %v\n", err)
	} else {
		output.ExternalRefs = external
	}

	// Write output (never outputs plaintext credentials)
	if err := json.NewEncoder(stdout).Encode(output); err != nil {
		fmt.Fprintf(stderr, "credential sync failed: write output: %v\n", err)
		return 1
	}

	return 0
}
