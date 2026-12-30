package connectorruntime

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-contracts/policybundlehealth"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/listenaddr"
	runcommand "github.com/HaikeiLabs/kei-connector-runtime/internal/run"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/secrets"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/socket"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/statecleanup"
	transcriptupload "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

const (
	defaultListenAddr     = "127.0.0.1:8085"
	shutdownTimeout       = 5 * time.Second // for open HTTP requests
	collectorPollInterval = time.Minute
)

// runServe starts the runtime-owned HTTP adapter. The adapter is deliberately
// separate from the one-shot stdin/stdout commands so existing harnesses keep
// their process protocol unchanged.
func runServe(args []string) int {
	if len(args) != 0 {
		fmt.Fprintln(os.Stderr, "serve does not accept positional arguments")
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg := configFromEnv()
	hidePlaceholderFromChildren(cfg)
	if _, err := newSessionCredentialStore(cfg); err == nil { // else serve ends with this error
		_, done := useLogFile(os.Stderr)
		defer done()
	}
	return runServeContext(ctx, cfg, runtimeSocketPathFromEnv(), envOr("KEI_PROXY_LISTEN_ADDR", defaultListenAddr))
}

func runtimeSocketPathFromEnv() string {
	return envOr("KEI_RUNTIME_SOCKET_PATH", socket.DefaultPathOS())
}

// listenServeSocket listens on the owner-only (0600) runtime socket. With an
// OpenShell placeholder no caller can prove itself with the token, so the
// peer's uid is also checked: only ownerUID is served.
func listenServeSocket(cfg Config, path string, ownerUID int) (net.Listener, error) {
	l, err := socket.Listen(path)
	if err != nil || !cfg.usesPlaceholder() {
		return l, err
	}
	return socket.OwnerOnly(l, ownerUID), nil
}

func runServeContext(ctx context.Context, cfg Config, socketPath, addr string) int {
	// The daemon may hold session credentials in memory; never dump it.
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		slog.Warn("runtime_core_limit_failed", "error", err)
	}
	// serve owns its state directory: it is the one process that refreshes
	// policy, ships audit, and reports heartbeats for it. Claim it
	// before any child starts, so a `runtime heartbeat` beside it can never
	// win the refresher lock and leave the daemon without an identity.
	releaseStateDir, err := keiruntime.ClaimStateDir(cfg.RuntimeStateDir)
	if err != nil {
		logFatal("runtime_state_dir_unavailable", "dir", cfg.RuntimeStateDir, "error", err,
			"hint", "kei-proxy serve runs the heartbeat, policy refresher and audit collector itself; stop any kei-proxy runtime heartbeat on this state directory")
		return 1
	}
	defer releaseStateDir()
	auditCrypto := auditcrypto.NewProvider(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken)
	auditYieldGate := keiruntime.NewAuditYieldGate()
	unregisterAuditYieldGate := keiruntime.RegisterAuditYieldGate(keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir), auditYieldGate)
	defer unregisterAuditYieldGate()
	canonicalSessions, err := keiruntime.OpenCanonicalSessionRegistry(cfg.RuntimeStateDir)
	if err != nil {
		slog.Warn("transcript canonical-session registry unavailable; transcript upload remains paused", "error", err)
		canonicalSessions = nil
	}
	local, err := newServeLocalPDP(cfg, serveSeams{auditCrypto: auditCrypto, auditYieldGate: auditYieldGate})
	if err != nil {
		logFatal("runtime_credential_release_invalid", "error", err)
		return 1
	}
	defer local.Close()
	transcriptCapture := newTranscriptCaptureCoordinator(cfg)
	transcriptBacklog, pushSource, transcriptErr := initServeTranscriptSpool(cfg.RuntimeStateDir)
	if transcriptErr != nil {
		slog.Warn("transcript source unavailable; retaining the durable backlog for upload and capture cleanup", "error", transcriptErr)
		pushSource = nil
	} else {
		pushSource.SetCaptureCoordinator(transcriptCapture)
	}
	setServeTranscriptPushSource(local, pushSource, canonicalSessions != nil)
	if canonicalSessions != nil && transcriptBacklog != nil {
		canonicalSessions.SetReferenceProvider(func() (keiruntime.CanonicalRegistryReferences, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			return transcriptBacklog.CanonicalReferences(ctx)
		})
	}
	localOptOut := strings.EqualFold(strings.TrimSpace(os.Getenv(diagnostics.FirstPartyDisabledEnv)), "true")
	credentialConfigured := !cfg.usesPlaceholder() && strings.TrimSpace(cfg.RuntimeToken) != "" && !strings.ContainsAny(cfg.RuntimeToken, "\r\n")
	local.SetFirstPartyTelemetryConfig(localOptOut, credentialConfigured)
	var firstPartyDiagnostics *diagnostics.FirstPartyExporter
	if !cfg.usesPlaceholder() {
		firstPartyDiagnostics = diagnostics.NewFirstParty(local.FirstPartyDiagnosticsEnabled, os.Getenv(diagnostics.FirstPartyDisabledEnv), cfg.RuntimeToken)
	}
	local.SetFirstPartyDiagnosticsRecorder(firstPartyDiagnostics)
	if firstPartyDiagnostics != nil {
		defer firstPartyDiagnostics.Shutdown(context.Background())
	}
	if !cfg.usesPlaceholder() {
		local.SetPiRunLifecycleRecorder(diagnostics.NewPiRunSpanExporter(local.FirstPartyDiagnosticsEnabled, os.Getenv(diagnostics.FirstPartyDisabledEnv), cfg.RuntimeToken))
	}
	// features are the catalog's advertised contract features, from whoami
	// and every heartbeat; new audit fields are sent only when advertised.
	var features keiruntime.CatalogFeatures
	whoami := features.UpdateFrom(func(ctx context.Context) (*keiruntime.Identity, error) {
		root, err := NewRuntimeClient(cfg.RuntimeControlPlaneURL, 10*time.Second).WhoAmI(ctx, cfg.RuntimeToken)
		if err != nil {
			return nil, err
		}
		return identityFromRoot(root), nil
	})
	local.SetIdentityResolver(whoami)
	unixListener, err := listenServeSocket(cfg, socketPath, os.Geteuid())
	if err != nil {
		logFatal("runtime_unix_listener_failed", "path", socketPath, "error", err)
		return 1
	}
	defer func() {
		_ = unixListener.Close()
		_ = os.Remove(socketPath)
	}()
	if !listenaddr.IsLoopback(addr) {
		slog.Warn("runtime_http_listener_not_loopback", "addr", addr,
			"hint", "KEI_PROXY_LISTEN_ADDR binds the TCP listener beyond loopback; the governed surface is the owner-only Unix socket, so keep this port off any network you do not control")
	}
	tcpListener, err := net.Listen("tcp", addr)
	if err != nil {
		logFatal("runtime_http_listener_failed", "addr", addr, "error", err)
		return 1
	}
	newServer := func(h http.Handler) *http.Server {
		return &http.Server{
			Handler:           h,
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       30 * time.Second,
			WriteTimeout:      2 * time.Minute,
			IdleTimeout:       2 * time.Minute,
		}
	}
	tcpHandler, socketHandler := newServeHandlers(cfg, local)

	// One supervisor owns every long-lived child. They share one context: a
	// signal or any child's fatal error stops all of them, and the collector
	// makes its final flush on the way out.
	var identity atomic.Pointer[keiruntime.Identity]
	sessions := openSessionMap(cfg)
	// First-party diagnostics read the trace session map; the collector keeps
	// sole write access to it.
	if local != nil {
		local.SetFirstPartyTraceResolver(sessions)
		local.SetCatalogFeatures(&features)
	}
	if sessions != nil {
		// Deferred before the supervisor waits, so it runs after the
		// collector's final flush.
		defer func() {
			if err := sessions.Close(); err != nil {
				slog.Warn("runtime_session_map_save_failed", "error", err)
			}
		}()
	}
	auditPath := keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir)
	// Before the first policy sync. Its answer can come before the refresher's.
	queueOwner := keiruntime.NewQueueOwner(auditPath, cfg.RuntimeStateDir, whoami)
	children := keiruntime.NewSupervisor(ctx)
	children.Go("http listener", func(ctx context.Context) error {
		return keiruntime.ServeHTTP(ctx, newServer(tcpHandler), tcpListener, shutdownTimeout)
	})
	children.Go("unix listener", func(ctx context.Context) error {
		return keiruntime.ServeHTTP(ctx, newServer(socketHandler), unixListener, shutdownTimeout)
	})
	children.Go("session sweeper", func(ctx context.Context) error {
		local.SweepSessions(ctx)
		return nil
	})
	children.GoService(func(ctx context.Context) func() { return statecleanup.Start(ctx, cfg.RuntimeStateDir) })
	children.GoService(func(ctx context.Context) func() {
		return keiruntime.StartPolicyRefresher(ctx, cfg,
			func() (*keiruntime.Identity, error) {
				id, err := whoami(ctx) // sets the features before Confirm lets the queue go
				if err != nil {
					return nil, err
				}
				queueOwner.Confirm(id.ID)
				return id, nil
			},
			func(identity *keiruntime.Identity) error {
				return SyncPolicyBundle(ctx, cfg, &RuntimeIdentity{
					ID: identity.ID, OrgID: identity.OrgID, WorkspaceID: identity.WorkspaceID, AgentID: identity.AgentID,
				}, 10*time.Second)
			},
			IsRuntimeRevocation,
			func() { RevokePolicyState(cfg) },
			func(id *keiruntime.Identity) {
				identity.Store(id)
				local.SetIdentity(id)
			},
			func(err error) {
				local.AfterSync(err)
				if err == nil && local.ModelProfileMetadataDue(time.Now()) {
					refreshModelProfileMetadata(ctx, NewControlPlaneModelProfileClient(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, 10*time.Second), local)
				}
			},
			keiruntime.WithClaimedStateDir(),
			keiruntime.WithBootstrapResult(func(syncErr error) {
				var bundleVersion int64
				var bundleDigest string
				if syncErr == nil {
					if store, err := policybundle.OpenStore(cfg.RuntimeStateDir); err == nil {
						if status, err := store.Status(time.Now().UTC()); err == nil {
							bundleVersion, bundleDigest = status.BundleVersion, status.BundleDigest
						}
					}
				}
				runID, _ := keiruntime.HeartbeatRunID(os.Getenv)
				event := keiruntime.PolicyBootstrapEvent(syncErr, bundleVersion, bundleDigest, version, runID, time.Now().UTC())
				_ = keiruntime.AppendLifecycleEvent(cfg.PolicyAuditPath(), cfg.PolicyAuditMaxBytes(), event)
			}),
			keiruntime.WithHarnessResync(keiruntime.NewHarnessResync(cfg, os.Getenv)),
			keiruntime.WithFirstPartyLifecycle(firstPartyDiagnostics),
		)
	})
	if cfg.IsRuntime() {
		children.GoService(auditCrypto.KeepFresh)
	}
	children.GoService(func(ctx context.Context) func() {
		return keiruntime.StartCollector(ctx, cfg, auditPath, collectorPollInterval, cfg.finalFlushTimeout(), keiruntime.WithQueueOwner(queueOwner),
			keiruntime.WithTraceStamping(keiruntime.NewTraceStamper(sessions, &features, keiruntime.WithInstallationSource(func() string {
				// A spawned harness joins its parent only when the parent ran
				// on this installation (eng spec spawned-harness-subagent §6).
				if id := identity.Load(); id != nil {
					return id.ID
				}
				return ""
			}))), keiruntime.WithCatalogFeatures(&features), keiruntime.WithCanonicalSessionRegistry(canonicalSessions), keiruntime.WithAuditYieldGate(auditYieldGate))
	})
	if sessions != nil {
		children.Go("session map", saveSessionMap(sessions, sessionMapSaveInterval))
	}
	if cfg.IsRuntime() {
		children.Go("heartbeat", serveHeartbeat(cfg, NewRuntimeClient(cfg.RuntimeControlPlaneURL, 15*time.Second), identity.Load, &features, firstPartyDiagnostics, serveTranscriptCapture{Coordinator: transcriptCapture, Backlog: transcriptBacklog, Registry: canonicalSessions}))
		if canonicalSessions != nil && transcriptBacklog != nil {
			children.Go("transcript worker", func(ctx context.Context) error {
				return runTranscriptWorker(ctx, cfg, pushSource, transcriptBacklog, transcriptCapture, canonicalSessions, auditYieldGate, identity.Load)
			})
		} else if canonicalSessions == nil {
			slog.Warn("transcript worker not started because canonical-session state is unavailable")
		}
	}
	slog.Info("runtime_http_listener_started", "addr", addr)
	slog.Info("runtime_unix_listener_started", "path", socketPath, "mode", "0600")

	if err := children.Wait(); err != nil {
		logFatal("runtime_serve_stopped", "error", err)
		return 1
	}
	return 0
}

// serveHeartbeat reports the daemon's liveness to the control plane with the
// v2 body until ctx ends. Transient catalog failures are retried by the loop;
// a rejected or revoked installation is fatal and stops the daemon.
type serveTranscriptCapture struct {
	Coordinator *keiruntime.TranscriptCaptureCoordinator
	Backlog     *transcriptupload.DurableBacklog
	Registry    *keiruntime.CanonicalSessionRegistry
}

type unavailableTranscriptPushSource struct{}

func (unavailableTranscriptPushSource) AppendTranscriptRecords(context.Context, string, []json.RawMessage) error {
	return &keiruntime.TranscriptPushError{Status: http.StatusServiceUnavailable, Code: "transcript_capture_unavailable", Message: "transcript capture is temporarily unavailable", Retryable: true}
}

func (unavailableTranscriptPushSource) PushTranscriptSession(context.Context, string, []json.RawMessage, bool) error {
	return &keiruntime.TranscriptPushError{Status: http.StatusServiceUnavailable, Code: "transcript_capture_unavailable", Message: "transcript capture is temporarily unavailable", Retryable: true}
}

func initServeTranscriptSpool(stateDir string) (*transcriptupload.DurableBacklog, *transcriptupload.PushSource, error) {
	backlog, err := transcriptupload.NewDurableBacklog(filepath.Join(stateDir, "transcripts", "backlog"), transcriptupload.DefaultTranscriptBacklog, false, nil)
	if err != nil {
		return nil, nil, err
	}
	source, err := transcriptupload.NewPushSource(backlog)
	if err != nil {
		return backlog, nil, err
	}
	return backlog, source, nil
}

func setServeTranscriptPushSource(local *keiruntime.LocalPDP, source *transcriptupload.PushSource, canonicalReady bool) {
	if local == nil {
		return
	}
	if source == nil || !canonicalReady {
		local.SetTranscriptPushSource(unavailableTranscriptPushSource{})
		return
	}
	local.SetTranscriptPushSource(source)
}

func serveHeartbeat(cfg Config, client keiruntime.HeartbeatClient, identity func() *keiruntime.Identity, features *keiruntime.CatalogFeatures, firstPartyLifecycle diagnostics.FirstPartyLifecycleRecorder, capture ...serveTranscriptCapture) func(context.Context) error {
	return func(ctx context.Context) error {
		runID, err := keiruntime.HeartbeatRunID(os.Getenv)
		if err != nil {
			slog.Warn("runtime_heartbeat_run_id_invalid", "error", err)
			runID = uuid.NewString()
		}
		envelope, err := keiruntime.HarnessEnvelopeFromEnv(os.Getenv)
		if err != nil {
			slog.Warn("runtime_heartbeat_envelope_invalid", "error", err)
			envelope = nil
		}
		interval := cfg.RuntimeHeartbeatInterval
		if interval <= 0 {
			interval = defaultRuntimeHeartbeatInterval
		}
		var loop *keiruntime.HeartbeatLoop
		if len(capture) > 0 {
			var backlog keiruntime.TranscriptCaptureBacklog
			if capture[0].Backlog != nil {
				backlog = capture[0].Backlog
			}
			loop = newRuntimeHeartbeatLoopWithCapture(cfg, client, interval, capture[0].Coordinator, backlog)
		} else {
			loop = newRuntimeHeartbeatLoop(cfg, client, interval)
		}
		loop.Report = versionedHeartbeatReport(runID, interval, time.Now(), envelope)
		loop.Versioned = true
		loop.Warn = os.Stderr
		if features != nil {
			loop.OnResponse = func(r *keiruntime.HeartbeatResponse) { features.Set(r.ContractFeatures) }
		}
		if len(capture) > 0 && capture[0].Registry != nil {
			loop.OnTranscriptCaptureConfig = func(config keiruntime.TranscriptCaptureConfig) {
				if config.State == keiruntime.TranscriptCapturePurging {
					if err := capture[0].Registry.ClearAfterTranscriptPurge(); err != nil {
						slog.Warn("canonical transcript registry purge cleanup failed", "error", err)
					}
				}
			}
		}
		loop.PolicyBundle = func() *policybundlehealth.Health {
			id := identity()
			if id == nil {
				return nil
			}
			return currentPolicyBundleHealth(cfg, &RuntimeIdentity{ID: id.ID, OrgID: id.OrgID, WorkspaceID: id.WorkspaceID})
		}
		loop.FirstPartyLifecycle = firstPartyLifecycle
		slog.Info("runtime_heartbeat_started", "interval", interval.String(), "run_id", runID)
		if err := loop.Run(ctx, true); err != nil {
			if IsRuntimeRevocation(err) {
				RevokePolicyState(cfg)
			}
			return fmt.Errorf("control plane rejected the runtime heartbeat: %w", err)
		}
		return nil
	}
}

// sessionMapSaveInterval is how often the daemon writes the session map's
// last-use times; mints are written as they happen.
const sessionMapSaveInterval = 5 * time.Minute

// openSessionMap opens the trace session map of the state directory,
// <state>/sessions.json. Only the process that claimed the
// directory (serve or runtime heartbeat) may open it. Without a state
// directory, or if the map cannot be opened, the process runs without trace
// stamping.
func openSessionMap(cfg Config) *sessionid.Resolver {
	if cfg.RuntimeStateDir == "" {
		return nil
	}
	ttl := cfg.SessionMapTTL
	if ttl <= 0 {
		ttl = defaultSessionMapTTL
	}
	sessions, err := sessionid.Open(cfg.RuntimeStateDir, ttl, time.Now)
	if err != nil {
		slog.Warn("runtime_session_map_unavailable", "dir", cfg.RuntimeStateDir, "error", err,
			"hint", "audit records ship without trace session IDs until the state directory is writable")
		return nil
	}
	if t := sessions.Trimmed(); t.Expired+t.OverLimit > 0 {
		slog.Info("runtime_session_map_trimmed", "expired", t.Expired, "over_limit", t.OverLimit, "kept", t.Kept,
			"max_unused", ttl.String(), "limit", sessionid.MaxSessions)
	}
	return sessions
}

// saveSessionMap writes the session map's last-use times every interval
// until ctx ends, and reports write failures.
func saveSessionMap(sessions *sessionid.Resolver, interval time.Duration) func(context.Context) error {
	return func(ctx context.Context) error {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-ticker.C:
				if err := sessions.Save(); err != nil {
					slog.Warn("runtime_session_map_save_failed", "error", err)
				}
			}
		}
	}
}

// serveSeams are dependencies a caller may supply; the zero value builds the
// production ones. auditCrypto is supplied by the daemon too, which keeps its
// recipients fresh.
type serveSeams struct {
	auditCrypto       *auditcrypto.Provider
	auditYieldGate    *keiruntime.AuditYieldGate
	providerTransport http.RoundTripper
}

// newServeLocalPDP builds the daemon's local PDP: decision audit goes to the
// spool and, with KEI_CREDENTIAL_RELEASE=identity, linked sessions and an
// owner session with matching linked bundle identity hold connector credentials
// in session stores; POST /v1/commands:run resolves credential references with
// them. The caller must Close it on exit.
func newServeLocalPDP(cfg Config, seams serveSeams) (*keiruntime.LocalPDP, error) {
	creds, err := newSessionCredentialStore(cfg)
	if err != nil {
		return nil, err
	}
	auditPath := keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir)
	auditSpool := keiruntime.NewAuditSpool(auditPath, cfg.AuditMaxBytes)
	auditSpool.SetAuditYieldGate(seams.auditYieldGate)
	emitFunc := func(data json.RawMessage) {
		if auditPath == "" {
			return
		}
		if err := auditSpool.Append(keiruntime.EventClassDecision, data); err != nil {
			slog.Error("runtime decision audit append failed", "path", auditPath, "error", err)
		}
	}
	auditCrypto := seams.auditCrypto
	if auditCrypto == nil {
		auditCrypto = auditcrypto.NewProvider(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken)
	}
	local := keiruntime.NewLocalPDP(cfg, emitFunc)
	local.SetArgsEncrypter(auditCrypto.EncryptCached)
	local.SetSessionIdleTTL(cfg.SessionIdleTTL)
	local.SetTokenlessOwnerSession(cfg.TokenlessOwnerSession)
	local.SetExportableServicePrincipals(cfg.ExportableServicePrincipals)
	if cfg.SessionBlockAlerts {
		local.SetSessionBlockReporter(keiruntime.NewSessionBlockReporter(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken))
	}
	if creds != nil {
		store := connectorSecretStore()
		secretResolver := invoke.SecretResolver{Locations: keiruntime.NewConnectorCredentialLocationsClient(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, 10*time.Second), Store: store}
		local.SetCredentialStore(creds)
		local.SetConnectorSecrets(secretResolver)
		local.SetCommandRunner(&runcommand.Daemon{
			Authorize:        local.ConnectorGrant,
			UseCredential:    local.UseCredential,
			ReportCredential: local.ReportCredentialResult,
			Secrets:          local.ConnectorSecrets(),
			AppendAudit: func(record []byte) error {
				emitFunc(record)
				return nil
			},
			AuditCrypto: auditCrypto,
		})
	}
	return local, nil
}

// newServeHandlers builds the TCP handler and the Unix socket handler (the
// TCP routes plus the local PDP's authorize and session routes). The owner-only
// Unix socket is the caller boundary for local authorize requests; all session
// routes still require the runtime token. The TCP handler exposes no PDP route.
func newServeHandlers(cfg Config, local *keiruntime.LocalPDP) (tcp, unix http.Handler) {
	base := newRuntimeHTTPHandler(cfg, local.Sessions).(*runtimeHTTPHandler)
	base.auditModelCredentialListing = func(r *http.Request, p *ModelProfile) {
		local.AuditModelCredentialListing(r, p.ProfileID, p.AgentID)
	}
	local.SetModelConfigHandler(http.HandlerFunc(base.handleModelConfig))
	socketHandler := local.NewSocketHandler(base, base.runtimeConfigError, base.authorized)
	versionedSocketHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/readyz" {
			w.Header().Set("X-Kei-Proxy-Version", version)
		}
		socketHandler.ServeHTTP(w, r)
	})
	return base, versionedSocketHandler
}

const (
	CredentialReleaseLegacy   = "legacy"
	CredentialReleaseIdentity = "identity"
)

// newSessionCredentialStore returns the session credential store for
// KEI_CREDENTIAL_RELEASE=identity, or nil for legacy. I11 is called on
// KEI_CREDENTIAL_RELEASE_URL, defaulting to the runtime control plane (the
// gateway's runtime host serves the resolve route).
func newSessionCredentialStore(cfg Config) (*credrelease.Store, error) {
	switch cfg.CredentialRelease {
	case "", CredentialReleaseLegacy:
		return nil, nil
	case CredentialReleaseIdentity:
	default:
		return nil, fmt.Errorf("KEI_CREDENTIAL_RELEASE must be %q or %q", CredentialReleaseIdentity, CredentialReleaseLegacy)
	}
	base := cfg.CredentialReleaseURL
	if base == "" {
		base = cfg.RuntimeControlPlaneURL
	}
	if err := keiruntime.ValidatePolicyControlPlaneURL(base, !cfg.IsProduction()); err != nil {
		return nil, fmt.Errorf("credential release URL is invalid: %w", err)
	}
	return credrelease.NewStore(credrelease.NewClient(base, cfg.RuntimeToken, 10*time.Second)), nil
}

type runtimeHTTPHandler struct {
	cfg      Config
	profiles ControlPlaneModelProfileClient
	client   *http.Client
	sessions *pdp.Sessions
	// auditModelCredentialListing records a deprecated model-key read;
	// nil records nothing.
	auditModelCredentialListing func(*http.Request, *ModelProfile)
}

// modelProfileAPIKey reads a model profile's API key from the secret store
// inside the daemon. A variable so tests can stand in for the store.
var modelProfileAPIKey = getModelProfileAPIKey

func newRuntimeHTTPHandler(cfg Config, sessions *pdp.Sessions) http.Handler {
	return &runtimeHTTPHandler{
		cfg:      cfg,
		profiles: NewControlPlaneModelProfileClient(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, 10*time.Second),
		client:   &http.Client{Timeout: 2 * time.Minute},
		sessions: sessions,
	}
}

func (h *runtimeHTTPHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/healthz":
		h.handleHealth(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/readyz":
		h.handleReady(w)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/model-config":
		h.handleModelConfig(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/model-profiles":
		h.handleModelProfiles(w, r)
	case r.Method == http.MethodGet && r.URL.Path == "/v1/models":
		h.handleModels(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (h *runtimeHTTPHandler) handleReady(w http.ResponseWriter) {
	if err := h.runtimeConfigError(); err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ready\n")
}

// handleHealth probes the resolved model provider with a bounded request to
// its /models endpoint. It is intentionally separate from runtime identity and
// heartbeat: the runtime can be alive and authenticated while the provider is
// unreachable. Only redacted error classes are returned; credential material
// and provider payloads never appear in the response or logs.
func (h *runtimeHTTPHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if err := h.runtimeConfigError(); err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	profile, err := h.resolveAssignedOrDefaultProfile(ctx)
	if err != nil {
		slog.Warn("health_probe_no_profile")
		writeRuntimeError(w, http.StatusServiceUnavailable, "health_no_profile", "no model profile assigned to this runtime")
		return
	}

	endpoint := strings.TrimRight(profile.Endpoint, "/") + "/models"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		slog.Warn("health_probe_request_build_failed")
		writeRuntimeError(w, http.StatusServiceUnavailable, "health_provider_unreachable", "provider health check failed")
		return
	}

	if profile.AuthType == "api_key" {
		apiKey, err := getModelProfileAPIKey(profile)
		if err != nil {
			slog.Warn("health_probe_credential_unavailable")
			writeRuntimeError(w, http.StatusServiceUnavailable, "health_credential_unavailable", "provider credential could not be resolved")
			return
		}
		if apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+apiKey)
		}
	}

	resp, err := h.client.Do(req)
	if err != nil {
		slog.Warn("health_probe_provider_unreachable")
		writeRuntimeError(w, http.StatusServiceUnavailable, "health_provider_unreachable", "provider health check failed")
		return
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		slog.Warn("health_probe_provider_unhealthy", "status", resp.StatusCode)
		writeRuntimeError(w, http.StatusServiceUnavailable, "health_provider_unhealthy", "provider returned non-200 status")
		return
	}

	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, "ok\n")
}

// handleModelProfiles serves GET /v1/model-profiles with active assigned
// profile metadata for the selected agent. The Unix-socket handler applies
// auth before reaching this method; TCP requires runtime-token auth.
func (h *runtimeHTTPHandler) handleModelProfiles(w http.ResponseWriter, r *http.Request) {
	if err := h.runtimeConfigError(); err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
		return
	}
	if !h.authorized(r) {
		writeRuntimeError(w, http.StatusUnauthorized, "invalid_runtime_token", "runtime authentication failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	profiles, err := h.profiles.ListRuntimeModelProfiles(ctx, r.URL.Query().Get("agent_id"))
	if err != nil {
		slog.Warn("model_profiles_lookup_failed", "error", err)
		writeRuntimeError(w, http.StatusBadGateway, "model_profiles_unavailable", "model profiles could not be resolved")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(profiles)
}

func (h *runtimeHTTPHandler) handleModels(w http.ResponseWriter, r *http.Request) {
	if err := h.runtimeConfigError(); err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
		return
	}
	if !h.authorized(r) {
		writeRuntimeError(w, http.StatusUnauthorized, "invalid_runtime_token", "runtime authentication failed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	profile, err := h.resolveSelectedModelProfile(ctx, r.URL.Query().Get("agent_id"), r.URL.Query().Get("profile_id"))
	if errors.Is(err, keiruntime.ErrModelProfileLookupFailed) {
		writeModelProfileLookupFailed(w, err)
		return
	}
	if err != nil || profile == nil || profile.Status != "active" {
		writeRuntimeError(w, http.StatusNotFound, "model_not_assigned", "no active assigned model profile was found")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"object": "list",
		"data":   []map[string]string{{"id": profile.DefaultModel, "object": "model"}},
	})
}

// handleModelConfig serves GET /v1/model-config: returns the selected
// assigned profile and its agent/profile identity as a config source for the
// harness. The Unix-socket handler applies auth before reaching this method;
// TCP requires runtime-token auth.
func (h *runtimeHTTPHandler) handleModelConfig(w http.ResponseWriter, r *http.Request) {
	if err := h.runtimeConfigError(); err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
		return
	}

	if !h.authorized(r) {
		writeRuntimeError(w, http.StatusUnauthorized, "invalid_runtime_token", "runtime authentication failed")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	profile, err := h.resolveSelectedModelProfile(ctx, r.URL.Query().Get("agent_id"), r.URL.Query().Get("profile_id"))
	if errors.Is(err, keiruntime.ErrModelProfileLookupFailed) {
		writeModelProfileLookupFailed(w, err)
		return
	}
	if err != nil {
		slog.Warn("model_config_no_profile", "error", err)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "no_profile"})
		return
	}
	if profile == nil {
		slog.Warn("model_config_nil_profile")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "no_profile"})
		return
	}
	if profile.Status != "" && profile.Status != "active" {
		slog.Warn("model_config_profile_revoked", "profile_id", profile.ProfileID, "status", profile.Status)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(map[string]string{"status": "profile_revoked"})
		return
	}

	resp := modelConfigResponse{
		AgentID: profile.AgentID, ProfileID: profile.ProfileID,
		Model: profile.DefaultModel, Endpoint: profile.Endpoint, AuthType: profile.AuthType, IsDefault: profile.IsDefault,
	}
	if profile.AuthType == "api_key" {
		// The reference is what the harness reads the key with.
		resp.CredentialSource, resp.SecretRef = profile.CredentialSource, profile.SecretRef
		if !h.cfg.OmitModelCredentialInListings {
			h.addDeprecatedModelCredential(r, profile, &resp)
		}
	} else {
		// auth_type none (or unset) is unchanged: an empty credential.
		empty := ""
		resp.Credential = &empty
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// modelConfigResponse is the GET /v1/model-config body for an active profile
// (testdata/model-config holds its contract fixtures). For an api_key profile
// it names the key's location (secret_ref) and, until the compatibility
// window ends, still carries the key as credential.
type modelConfigResponse struct {
	AgentID          string   `json:"agent_id"`
	ProfileID        string   `json:"profile_id"`
	Model            string   `json:"model"`
	Endpoint         string   `json:"endpoint"`
	AuthType         string   `json:"auth_type,omitempty"`
	CredentialSource string   `json:"credential_source,omitempty"`
	SecretRef        string   `json:"secret_ref,omitempty"`
	Credential       *string  `json:"credential,omitempty"`
	CredentialError  string   `json:"credential_error,omitempty"`
	Deprecations     []string `json:"deprecations,omitempty"`
	IsDefault        bool     `json:"is_default"`
}

// addDeprecatedModelCredential adds the profile's API key to resp for the
// compatibility window: marked deprecated, logged and audited. A failed read
// leaves the key out with credential_error; the reference still answers.
func (h *runtimeHTTPHandler) addDeprecatedModelCredential(r *http.Request, profile *ModelProfile, resp *modelConfigResponse) {
	apiKey, err := modelProfileAPIKey(profile)
	if err != nil {
		slog.Warn("model_config_credential_unavailable", "profile_id", profile.ProfileID)
		resp.CredentialError = "credential_unavailable"
		return
	}
	resp.Credential = &apiKey
	resp.Deprecations = []string{keiruntime.ModelCredentialListingDeprecation}
	slog.Warn("model_credential_listing_deprecated", "profile_id", profile.ProfileID, "surface", "GET /v1/model-config",
		"remedy", "read the key from secret_ref with the harness's own identity, then set KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false")
	if h.auditModelCredentialListing != nil {
		h.auditModelCredentialListing(r, profile)
	}
}

// refreshModelProfileMetadata updates the /v1/agent-config model snapshot
// from the agent's assigned profile. It runs in the policy refresher, never on
// a request, and copies only non-secret fields (no API key, secret_ref or
// backend). A transient error keeps the previous snapshot, which the route
// still serves only while the bundle assigns that profile; an inactive or
// missing profile clears it.
func refreshModelProfileMetadata(ctx context.Context, profiles ControlPlaneModelProfileClient, local *keiruntime.LocalPDP) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	profile, err := profiles.GetRuntimeAssignedModelProfile(ctx)
	if err != nil {
		slog.Warn("agent_config_model_profile_refresh_failed", "error", err)
		return
	}
	if profile == nil || (profile.Status != "" && profile.Status != "active") {
		local.SetModelProfileMetadata(nil)
		return
	}
	local.SetModelProfileMetadata(&keiruntime.ModelProfileMetadata{
		ProfileID: profile.ProfileID, Model: profile.DefaultModel, Endpoint: profile.Endpoint, IsDefault: profile.IsDefault,
	})
}

// connectorSecretStore is the tenant secret store for connector credentials:
// the same backends model profiles use. Without one, opaque_ref connectors
// deny credential_backend_unavailable.
func connectorSecretStore() secrets.Store {
	store, err := secrets.NewStoreFromEnv()
	if err != nil {
		return nil
	}
	return store
}

func (h *runtimeHTTPHandler) runtimeConfigError() error {
	if err := runtimetoken.Validate(h.cfg.RuntimeTokenSource, h.cfg.RuntimeToken); err != nil {
		return err
	}
	if h.cfg.RuntimeControlPlaneURL == "" {
		return errors.New("KEI_RUNTIME_CONTROL_PLANE_URL is required")
	}
	if err := keiruntime.ValidatePolicyControlPlaneURL(h.cfg.RuntimeControlPlaneURL, !h.cfg.IsProduction()); err != nil {
		return fmt.Errorf("KEI_RUNTIME_CONTROL_PLANE_URL is invalid: %w", err)
	}
	return nil
}

// authorized reports whether r carries the runtime token. An OpenShell
// placeholder is not a secret, so it never authenticates a caller.
func (h *runtimeHTTPHandler) authorized(r *http.Request) bool {
	if h.cfg.usesPlaceholder() {
		return false
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	return token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(h.cfg.RuntimeToken)) == 1
}

func (h *runtimeHTTPHandler) resolveSelectedModelProfile(ctx context.Context, agentID, profileID string) (*ModelProfile, error) {
	if agentID != "" {
		parsed, err := uuid.Parse(agentID)
		if err != nil || parsed == uuid.Nil {
			return nil, fmt.Errorf("invalid agent_id")
		}
		agentID = parsed.String()
	}
	if profileID != "" {
		parsed, err := uuid.Parse(profileID)
		if err != nil || parsed == uuid.Nil {
			return nil, fmt.Errorf("invalid profile_id")
		}
		return h.profiles.GetRuntimeModelProfileForAgent(ctx, parsed.String(), agentID)
	}
	if agentID != "" {
		return h.profiles.GetRuntimeAssignedModelProfileForAgent(ctx, agentID)
	}
	return h.profiles.GetRuntimeAssignedModelProfile(ctx)
}

func (h *runtimeHTTPHandler) resolveAssignedOrDefaultProfile(ctx context.Context) (*ModelProfile, error) {
	profile, err := h.profiles.GetRuntimeAssignedModelProfile(ctx)
	if err != nil {
		return nil, err
	}
	if profile == nil {
		return nil, fmt.Errorf("runtime has no active model profile assigned to its default agent (or has no default agent assigned)")
	}
	return profile, nil
}

// writeModelProfileLookupFailed answers like GET /v1/model-profiles does when
// its lookup fails, so a harness does not take an outage for "no profile".
func writeModelProfileLookupFailed(w http.ResponseWriter, err error) {
	slog.Warn("model_profile_lookup_failed", "error", err)
	writeRuntimeError(w, http.StatusBadGateway, "model_profiles_unavailable", "model profiles could not be resolved")
}

func writeRuntimeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"message": message, "type": "runtime_error", "code": code},
	})
}
