package connectorruntime

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/daemonstatus"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/hooks"
	processspawn "github.com/HaikeiLabs/kei-connector-runtime/internal/processspawn"
	runcommand "github.com/HaikeiLabs/kei-connector-runtime/internal/run"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// runPolicy implements `kei-proxy policy sync|show`.
func runPolicy(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: kei-proxy policy <sync|show>")
		return 1
	}
	cfg := configFromEnv()
	switch args[0] {
	case "sync":
		identityFunc := func() (*keiruntime.Identity, error) {
			identity, err := NewRuntimeClient(cfg.RuntimeControlPlaneURL, 30*time.Second).WhoAmI(context.Background(), cfg.RuntimeToken)
			if err != nil {
				return nil, err
			}
			return identityFromRoot(identity), nil
		}
		syncBundle := func(identity *keiruntime.Identity) error {
			return SyncPolicyBundle(context.Background(), cfg, &RuntimeIdentity{
				ID: identity.ID, OrgID: identity.OrgID, WorkspaceID: identity.WorkspaceID, AgentID: identity.AgentID,
			}, 30*time.Second)
		}
		forceSyncBundle := func(identity *keiruntime.Identity) error {
			return ForceRefreshPolicyBundle(context.Background(), cfg, &RuntimeIdentity{
				ID: identity.ID, OrgID: identity.OrgID, WorkspaceID: identity.WorkspaceID, AgentID: identity.AgentID,
			}, 30*time.Second)
		}
		recordQueueOwner(cfg)
		return keiruntime.RunPolicySync(context.Background(), args[1:], os.Stdout, os.Stderr, cfg, identityFunc, syncBundle, IsRuntimeRevocation, func() { RevokePolicyState(cfg) }, forceSyncBundle)
	case "show":
		return keiruntime.RunPolicyShow(args[1:], os.Stdout, os.Stderr, cfg)
	}
	fmt.Fprintf(os.Stderr, "Error: unknown policy command %q\n", args[0])
	return 1
}

// Main runs the kei-proxy command line with args (os.Args[1:]) and returns
// the process exit code. buildVersion is the release version injected into
// the cmd/kei-proxy entrypoint; it is reported by the version command and in
// runtime heartbeats.
func Main(buildVersion string, args []string) int {
	version = buildVersion

	if len(args) < 1 {
		usage()
		return 1
	}

	if len(args) > 1 && isHelpArg(args[1]) && printCommandHelp(os.Stdout, args[0]) {
		return 0
	}

	// With a token source set, check it before any command can use the token:
	// not every command validates its configuration. authorize (also reached
	// by bare flags) does, with its own exit codes.
	switch {
	case os.Getenv(runtimetoken.SourceEnv) == "", strings.HasPrefix(args[0], "-"),
		args[0] == "authorize", args[0] == "status", args[0] == "telemetry", args[0] == "version", args[0] == "help":
	default:
		if err := configFromEnv().Validate(); err != nil {
			fmt.Fprintf(os.Stderr, "Error: invalid configuration with %s set: %v\n", runtimetoken.SourceEnv, err)
			return 1
		}
	}

	var code int
	if args[0] == "authorize" {
		code = runAuthorize(args[1:])
	} else if args[0] == "hook" {
		code = runHook(args[1:])
	} else if args[0] == "collector" {
		code = runCollector(args[1:])
	} else if args[0] == "model" {
		code = runModel(args[1:])
	} else if args[0] == "credential" {
		code = keiruntime.RunCredential(args[1:], configFromEnv())
	} else if args[0] == "run" {
		code = runProxyRun(args[1:])
	} else if args[0] == "spawn" {
		cfg := configFromEnv()
		code = processspawn.Run(args[1:], os.Stdout, os.Stderr, processspawn.Config{SocketPath: runtimeSocketPathFromEnv(), RuntimeToken: cfg.RuntimeToken, SessionID: session.IDFromEnv()})
	} else if args[0] == "identity" {
		code = keiruntime.RunIdentity(args[1:], os.Stdout, os.Stderr, configFromEnv(), NewRuntimeClient)
	} else if args[0] == "runtime" {
		code = runRuntime(args[1:])
	} else if args[0] == "harness" {
		code = runHarness(args[1:])
	} else if args[0] == "serve" {
		code = runServe(args[1:])
	} else if args[0] == "status" {
		code = daemonstatus.Run(args[1:], os.Stdout, os.Stderr)
	} else if args[0] == "telemetry" {
		code = daemonstatus.RunTelemetry(args[1:], os.Stdout, os.Stderr)
	} else if args[0] == "policy" {
		code = runPolicy(args[1:])
	} else if args[0] == "version" || args[0] == "-v" || args[0] == "--version" {
		printVersion(os.Stdout)
	} else if args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		usage()
	} else if hasTopLevelFlags(args) {
		code = runAuthorize(args)
	} else {
		fmt.Fprintf(os.Stderr, "Error: unknown command %q\n\n", args[0])
		usage()
		code = 1
	}
	return code
}

func runHook(args []string) int {
	cfg := configFromEnv()
	hidePlaceholderFromChildren(cfg)
	auditProv := auditcrypto.NewProvider(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken)
	var firstPartyDiagnostics diagnostics.FirstPartyToolOutcomeRecorder
	if !cfg.usesPlaceholder() && !strings.EqualFold(strings.TrimSpace(os.Getenv(diagnostics.FirstPartyDisabledEnv)), "true") {
		firstPartyDiagnostics = diagnostics.NewFirstPartySocketReporter(runtimeSocketPathFromEnv())
	}
	var diagnosticExporter *diagnostics.Exporter
	if diagnosticConfig, enabled, err := diagnostics.ConfigFromEnv(os.Getenv); err == nil && enabled {
		// Diagnostics are optional. Configuration/exporter failures must not
		// affect the existing required audit spool or hook result.
		diagnosticExporter, _ = diagnostics.NewLogsOnly(context.Background(), diagnosticConfig)
	}
	if diagnosticExporter != nil {
		defer func() {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			_ = diagnosticExporter.Shutdown(ctx)
		}()
	}
	return hooks.Run(args, os.Stdin, os.Stdout, os.Stderr, hooks.Config{
		RuntimeStateDir:       cfg.RuntimeStateDir,
		AuditCrypto:           auditProv,
		AppendAudit:           hooks.SpoolAppender(cfg.AuditPath, cfg.RuntimeStateDir, cfg.AuditMaxBytes),
		SubjectSource:         session.NewSocketSubjectSource(runtimeSocketPathFromEnv(), cfg.RuntimeToken),
		CodexDecisionSource:   hooks.CodexNativeDecision,
		Diagnostics:           diagnosticExporter,
		FirstPartyDiagnostics: firstPartyDiagnostics,
	})
}

func runProxyRun(args []string) int {
	cfg := configFromEnv()
	if cfg.usesPlaceholder() {
		// Legacy run must send the token in a request body, and identity run
		// needs the token-only POST /v1/commands:run.
		fmt.Fprintf(os.Stderr, "Error: run is not available with %s=%s\n", runtimetoken.SourceEnv, runtimetoken.SourceOpenShell)
		return 1
	}
	socketPath := runtimeSocketPathFromEnv()
	daemonSocket := ""
	switch cfg.CredentialRelease {
	case "", CredentialReleaseLegacy:
	case CredentialReleaseIdentity:
		// The serve daemon resolves the references from the session and
		// spawns the child; this process is only its socket client.
		daemonSocket = socketPath
	default:
		fmt.Fprintf(os.Stderr, "Error: KEI_CREDENTIAL_RELEASE must be %q or %q\n", CredentialReleaseIdentity, CredentialReleaseLegacy)
		return 1
	}
	auditProv := auditcrypto.NewProvider(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken)
	return runcommand.Run(args, os.Stdout, os.Stderr, runcommand.Config{
		DaemonSocket:    daemonSocket,
		RuntimeToken:    cfg.RuntimeToken,
		RuntimeStateDir: cfg.RuntimeStateDir, ProviderUserID: cfg.ProviderUserID,
		ControlPlaneURL: cfg.RuntimeControlPlaneURL, SocketPath: socketPath,
		AuditCrypto: auditProv,
		AppendAudit: func(record []byte) error {
			return keiruntime.NewAuditSpool(cfg.AuditPath, cfg.AuditMaxBytes).Append(keiruntime.EventClassDecision, record)
		},
	})
}

// runHarness is CLI wiring; discovery and sync behavior live in pkg/harness.
func runHarness(args []string) int {
	if len(args) < 2 || args[0] != "tools" || args[1] != "sync" {
		fmt.Fprintln(os.Stderr, "usage: kei-proxy harness tools sync")
		return 2
	}
	cfg := configFromEnv()
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "harness tools sync configuration invalid: %v\n", err)
		return 1
	}
	client := runtimeToolRegistryClient{client: NewRuntimeClient(cfg.RuntimeControlPlaneURL, 15*time.Second)}
	return keiruntime.RunHarnessToolsSync(args[2:], os.Stderr, cfg.RuntimeToken, client)
}

type runtimeToolRegistryClient struct{ client RuntimeClient }

func (c runtimeToolRegistryClient) SyncTools(ctx context.Context, token string, manifest []byte) error {
	var clientManifest ToolManifest
	if err := json.Unmarshal(manifest, &clientManifest); err != nil {
		return fmt.Errorf("decode discovered tool manifest")
	}
	return c.client.SyncTools(ctx, token, &clientManifest)
}

func runModel(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "profile":
			return runModelProfile(args[1:])
		case "profiles":
			return runModelProfiles(args[1:])
		}
	}
	return runModelInvoke(args)
}

func hasTopLevelFlags(args []string) bool {
	for _, arg := range args {
		if arg == "--user-id" || len(arg) > len("--user-id=") && arg[:len("--user-id=")] == "--user-id=" {
			return true
		}
	}
	return false
}

func usage() {
	fmt.Fprint(os.Stderr, `kei-proxy - tenant-side runtime policy engine

A long-running serve daemon plus one-shot CLI commands. The serve daemon is
what a harness talks to: it decides tool calls against the local policy
bundle over an owner-only Unix socket (and an optional TCP listener).
Customer-hosted runtimes resolve credential metadata from Kei and fetch
values from the configured secret store. Emits each decision as a
structured JSON audit event on stderr.

Usage:
  kei-proxy <command> [flags]

Commands:
  serve        run the local daemon: sessions, policy decisions, model profiles, audit
  status       report local daemon availability and readiness (read-only)
  telemetry    report first-party diagnostics eligibility and delivery (read-only)
  runtime      check the installation credential (bootstrap) or report liveness (heartbeat)
  policy sync [--force]  fetch, validate and persist the installation's policy bundle; --force requests fresh issuance
  policy show  print the persisted policy bundle's version and enforcement state
  credential   sync connector credentials into the configured secret store
  model        model profile and invocation commands
  hook         report-only harness tool-use hook
  run          run a child process with connector credentials and audit
  spawn        run a local child; --harness tags Claude Code, Codex, or OpenCode for a process span
  identity     link a platform identity, or check its status
  harness      discover tools from all installed harness kinds and sync metadata
  collector    ship pending audit JSONL records to the control plane (idempotent, resumable)
  authorize    deprecated one-shot decision; harnesses use the serve socket instead
  help         show this help

Run "kei-proxy <command> --help" for a command's usage.

Environment:
  KEI_RUNTIME_CONTROL_PLANE_URL public Kei gateway URL for a customer-hosted runtime
  KEI_RUNTIME_TOKEN          installation credential from the customer secret manager
  KEI_RUNTIME_TOKEN_SOURCE   unset (default): KEI_RUNTIME_TOKEN is the credential itself;
                            openshell: it is an OpenShell provider placeholder, and a real
                            token is refused (see docs/openshell.md)
  KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true unconditionally opts this process out of
                            first-party diagnostics, regardless of the enablement setting
  KEI_CREDENTIAL_STORE_INSTALLATION_ID credential store to register for sync
  KEI_CREDENTIAL_SYNC_KEY_ID sync recipient key identifier
  KEI_CREDENTIAL_SYNC_PRIVATE_KEY base64 X25519 private key for sync (deprecated;
                            prefer the key file below, which other same-user processes cannot read)
  KEI_CREDENTIAL_SYNC_PRIVATE_KEY_FILE file holding the base64 X25519 private key for sync;
                            must be a regular file with 0400 or 0600 permissions; wins over the
                            environment variable
  KEI_PROXY_AUDIT           audit JSONL file path (authorize appends, collector ships; when
                            unset, hooks append to and the collector ships
                            $KEI_RUNTIME_STATE_DIR/audit/harness-tool.jsonl)
  KEI_PROXY_AUDIT_MAX_BYTES total audit spool cap in bytes (default 104857600, 100 MiB)
  KEI_AUDIT_FINAL_FLUSH_TIMEOUT serve and runtime heartbeat: how long they try to send the audit
                            queue when stopped (Go duration, default 5s, at most 5m); keep it
                            below the container's stop grace period
  KEI_RUNTIME_SOCKET_PATH   local HTTP Unix socket (serve; default platform-dependent, see docs/unix-socket.md)
  KEI_SESSION_ID            daemon session id from PUT /v1/session (kei.session/v2); authorize,
                            run and hook send it as X-Kei-Session (--session)
  KEI_SESSION_IDLE_TTL      serve: idle lifetime of a named session (Go duration, default 30m)
  KEI_SESSION_MAP_TTL       serve and runtime heartbeat: how long a conversation's trace session ID
                            is kept after its last use (Go duration, default 24h)
  KEI_RUNTIME_STATE_DIR     protected policy bundle state directory (default: macOS
                            $HOME/Library/Application Support/kei-proxy; Linux root
                            /var/lib/kei-proxy; Linux non-root $XDG_STATE_HOME/kei-proxy
                            or $HOME/.local/state/kei-proxy; see docs/policy-bundles.md)
  KEI_PROXY_SPAN_ID         span id for the invocation (stable dedupe key)
  KEI_PROXY_PROCESS_SPAWN_HANDLE runtime-minted one-use local child context
  KEI_PROXY_TRACE_SESSION_ID, KEI_PROXY_AGENT_RUN_ID active Pi run keys for spawn
  KEI_PROXY_PARENT_SPAN     parent span id (delegation chain)
  KEI_PROXY_DELEGATION_DEPTH delegation depth (0 = direct)
  KEI_PROXY_AGENT_ID        optional per-call agent id override; harnesses get their
                            assigned agent from whoami (heartbeat identity event)
  KEI_PROXY_AGENT_VERSION   agent version
  KEI_PROXY_FRAMEWORK       agent framework (e.g. claude, codex)
  KEI_TOOL_MANIFEST        path to a v3/v4 tool manifest; bootstrap sync negotiates its schema
  KEI_SECRETS_BACKEND      the single secret store this install uses: aws-secrets-manager,
                            azure-key-vault, or gcp-secret-manager. Unset (default) means no
                            secret store; every secret call fails closed. Unknown values fail
                            at startup.

Examples:
  kei-proxy runtime bootstrap
  kei-proxy serve
  kei-proxy policy show
  kei-proxy identity link --platform discord --platform-user-id 123456789
  kei-proxy model profile [--agent-id AGENT_UUID] [--profile-id PROFILE_UUID]
  kei-proxy model profiles [--agent-id AGENT_UUID]
  kei-proxy spawn --harness codex -- codex [args...]
`)
}
