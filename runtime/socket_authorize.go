package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/HaikeiLabs/kei-connector-contracts/canonical"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-contracts/authorizerequest"
	"github.com/HaikeiLabs/kei-connector-contracts/contract"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/denyhint"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

const (
	authorizeRequestSchema  = "kei.authorize-request/v1"
	authorizeResponseSchema = "kei.authorize-response/v1"
	// credentialReleaseRequestSchema/ResponseSchema are the pass-through
	// credential-release route (kei-connector-contracts docs/credential-passthrough.md).
	credentialReleaseRequestSchema  = "kei.credential-release-request/v1"
	credentialReleaseResponseSchema = "kei.credential-release-response/v1"
	sessionSchema                   = "kei.session/v1"
	// sessionSchemaV2 creates a named session (multi-session socket API).
	sessionSchemaV2              = "kei.session/v2"
	bundleStatusSchema           = "kei.policy-bundle-status/v1"
	maxSocketRequest             = 64 << 10
	maxSocketPlanRequest         = 192 << 10
	maxSocketToolManifestRequest = maxToolManifestBytes
)

type socketAuthorizeRequest struct {
	Schema          string                    `json:"schema"`
	Tool            string                    `json:"tool,omitempty"`
	Action          string                    `json:"action,omitempty"`
	Resource        string                    `json:"resource,omitempty"`
	AgentID         string                    `json:"agent_id,omitempty"`
	Connector       *socketAuthorizeConnector `json:"connector,omitempty"`
	SpanID          string                    `json:"span_id,omitempty"`
	ParentSpan      string                    `json:"parent_span,omitempty"`
	DelegationDepth int                       `json:"delegation_depth,omitempty"`
	Framework       string                    `json:"framework,omitempty"`
	ToolArgsDigest  string                    `json:"tool_args_digest,omitempty"`
	ToolArgs        json.RawMessage           `json:"tool_args,omitempty"`
	ToolContext     json.RawMessage           `json:"tool_context,omitempty"`
	MCPManifestHash string                    `json:"mcp_manifest_hash,omitempty"`
	OnBehalfOf      string                    `json:"on_behalf_of,omitempty"`
	// ShellCommand is accepted only over the tenant-local socket. It is used to
	// evaluate shell: policies, and is recorded only as ciphertext that the
	// organization's own audit keys open (encryptShellCommand). Its plaintext
	// is never copied to audit events, logs, or responses.
	ShellCommand string `json:"shell_command,omitempty"`
	// Caller is optional caller metadata for the audit trail (see the
	// kei-connector-contracts authorizerequest schema). It is never a policy input.
	Caller *authorizerequest.Caller `json:"caller,omitempty"`
	// BindingVersion optionally pins a connector plan to one binding version
	// (contracts #124's kei.authorize-request/v1 field, mirrored locally):
	// the plan denies with binding_stale when the pinned version is not the
	// bundle's. Agentware runners send it from the tool manifest.
	BindingVersion string `json:"binding_version,omitempty"`
	// Trace is the SDK's agent run for the audit trail. It is
	// never a policy input.
	Trace *socketTrace `json:"trace,omitempty"`
	// SpawnedBy names the SDK run that launched this harness (eng spec
	// spawned-harness-subagent §3), beside caller. It is audit metadata for
	// the collector, never a policy input; the harness retries without it on
	// HTTP 400.
	SpawnedBy *spoolSpawnedBy `json:"spawned_by,omitempty"`
}

type socketAuthorizeConnector struct {
	ConnectorID string `json:"connector_id"`
	Capability  string `json:"capability"`
}

// validate checks a spawned_by against its request (eng spec
// spawned-harness-subagent §3, §7): all three IDs present and well formed,
// beside a caller that names its harness and session ref, and never together
// with the SDK's own trace. A nil spawned_by is valid: it is optional.
// Errors name the field, never its value.
func (b *spoolSpawnedBy) validate(caller *authorizerequest.Caller, trace *socketTrace) error {
	if b == nil {
		return nil
	}
	if trace != nil {
		return errors.New("spawned_by cannot be combined with trace")
	}
	if caller == nil || caller.Harness == nil || *caller.Harness == "" || caller.SessionRef == nil || *caller.SessionRef == "" {
		return errors.New("spawned_by needs caller harness and session_ref")
	}
	if b.InstallationID == "" || b.TraceSessionID == "" || b.AgentRunID == "" {
		return errors.New("spawned_by needs installation_id, trace_session_id, and agent_run_id")
	}
	if installation, err := uuid.Parse(b.InstallationID); err != nil || installation.String() != b.InstallationID {
		return errors.New("spawned_by installation_id must be a canonical lowercase UUID")
	}
	if _, err := traceref.ParseID(b.TraceSessionID); err != nil {
		return errors.New("spawned_by trace_session_id must be a lowercase UUIDv7")
	}
	if _, err := traceref.ParseID(b.AgentRunID); err != nil {
		return errors.New("spawned_by agent_run_id must be a lowercase UUIDv7")
	}
	return nil
}

type socketAuthorizeResponse struct {
	Schema              string          `json:"schema"`
	Decision            string          `json:"decision"` // permit | deny | unmatched
	ReasonCode          string          `json:"reason_code,omitempty"`
	SyntaxCode          string          `json:"syntax_code,omitempty"`
	Hint                string          `json:"hint,omitempty"`
	DenySource          string          `json:"deny_source,omitempty"`
	Reason              string          `json:"reason,omitempty"`
	PolicyID            string          `json:"policy_id,omitempty"`
	PolicyBundleVersion *int64          `json:"policy_bundle_version,omitempty"`
	PolicyBundleDigest  string          `json:"policy_bundle_digest,omitempty"`
	PolicyRevision      *int64          `json:"policy_revision,omitempty"`
	BundleState         string          `json:"bundle_state"`
	Enrollment          json.RawMessage `json:"enrollment,omitempty"`
}

// socketCredentialReleaseResponse is the pass-through answer. On
// allow it carries the connector credential value + expiry and the policy
// metadata; on a policy deny or a missing/expired credential it carries a
// typed reason_code and no credential (never a fallback).
type socketCredentialReleaseResponse struct {
	Schema              string                       `json:"schema"`
	Decision            string                       `json:"decision"`
	ReasonCode          string                       `json:"reason_code,omitempty"`
	Reason              string                       `json:"reason,omitempty"`
	Credential          *socketCredentialReleaseCred `json:"credential,omitempty"`
	PolicyID            string                       `json:"policy_id,omitempty"`
	PolicyBundleVersion *int64                       `json:"policy_bundle_version,omitempty"`
	PolicyBundleDigest  string                       `json:"policy_bundle_digest,omitempty"`
	PolicyRevision      *int64                       `json:"policy_revision,omitempty"`
	BundleState         string                       `json:"bundle_state"`
}

type socketCredentialReleaseCred struct {
	ConnectorID  string `json:"connector_id"`
	Issuer       string `json:"issuer"`
	Resource     string `json:"resource"`
	AccountModel string `json:"account_model"`
	AccessToken  string `json:"access_token"`
	ExpiresAt    string `json:"expires_at"`
}

type socketSessionRequest struct {
	Schema               string          `json:"schema"`
	AgentID              string          `json:"agent_id,omitempty"`
	ServicePrincipalID   string          `json:"service_principal_id,omitempty"`
	ServicePrincipalName string          `json:"service_principal_name,omitempty"`
	UserID               string          `json:"user_id,omitempty"`
	Email                string          `json:"email,omitempty"`
	Status               string          `json:"status"`
	Enrollment           json.RawMessage `json:"enrollment,omitempty"`
	Source               string          `json:"source,omitempty"`
	ExternalID           string          `json:"external_id,omitempty"`
}

type EmitAuditFunc func(json.RawMessage)

// ToolRegistrar syncs a validated tool manifest to the catalog using the
// runtime installation credential and returns the catalog's sync counts.
type ToolRegistrar interface {
	RegisterTools(context.Context, string, *ToolManifest) (*ToolSyncResponse, error)
}

type runtimeToolRegistrar struct{ client *runtimeClient }

func (r runtimeToolRegistrar) RegisterTools(ctx context.Context, token string, manifest *ToolManifest) (*ToolSyncResponse, error) {
	return r.client.SyncToolsWithResponse(ctx, token, manifest)
}

type socketDecisionEvent struct {
	SpanID          string `json:"span_id"`
	InvokedAt       string `json:"invoked_at"`
	DelegationDepth int    `json:"delegation_depth"`
	AgentID         string `json:"agent_id"`
	Framework       string `json:"framework"`
	ToolName        string `json:"tool_name"`
	// ConnectorID and ConnectorCapability are set when the request named a
	// connector capability. tool_name keeps the harness tool name the caller
	// sent; the connector is recorded here so the two never overwrite each
	// other and connector rows stay queryable by connector.
	ConnectorID         *string  `json:"connector_id,omitempty"`
	ConnectorCapability *string  `json:"connector_capability,omitempty"`
	InvokingSubject     string   `json:"invoking_subject"`
	OnBehalfOf          string   `json:"on_behalf_of,omitempty"`
	ResourcesTouched    []string `json:"resources_touched"`
	Decision            string   `json:"decision"`
	DenySource          string   `json:"deny_source"`
	ReasonCode          string   `json:"reason_code"`
	SyntaxCode          string   `json:"syntax_code,omitempty"`
	PolicyID            *string  `json:"policy_id,omitempty"`
	PolicyReason        *string  `json:"policy_reason,omitempty"`
	PolicyBundleVersion *int64   `json:"policy_bundle_version,omitempty"`
	PolicyBundleDigest  string   `json:"policy_bundle_digest,omitempty"`
	PolicyRevision      *int64   `json:"policy_revision,omitempty"`
	BundleState         string   `json:"bundle_state"`
	OrgID               *string  `json:"org_id,omitempty"`
	WorkspaceID         *string  `json:"workspace_id,omitempty"`
	ParentSpan          *string  `json:"parent_span,omitempty"`
	ToolArgsDigest      *string  `json:"tool_args_digest,omitempty"`
	SessionID           *string  `json:"session_id,omitempty"`
	CallerHarness       *string  `json:"caller_harness,omitempty"`
	CallerOrigin        *string  `json:"caller_origin,omitempty"`
	CallerSessionRef    *string  `json:"caller_session_ref,omitempty"`
	// CredentialKind is set only when the call handed out a connector
	// credential (kei-connector-contracts audit.CredentialKind): secret_store
	// or oauth. The credential itself, and whether or how often a session's
	// credentials were released, are never recorded.
	CredentialKind string `json:"credential_kind,omitempty"`
	// SubjectSource is how InvokingSubject was bound (pdp.SubjectSourceFor):
	// cli, linked_identity, installation_owner, service_principal or
	// unauthenticated. Empty when unknown. Catalogs before migration 217
	// reject the field, so this runtime needs that catalog first.
	SubjectSource string `json:"subject_source,omitempty"`
	// ArgsCiphertext and RecipientKeyIDs: see DecisionEvent.
	ArgsCiphertext  string   `json:"args_ciphertext,omitempty"`
	RecipientKeyIDs []string `json:"recipient_key_ids,omitempty"`
	// Trace is the SDK's run, spooled for the collector, which adds the trace
	// session or, for a catalog without trace_ref_v1, removes it.
	Trace *socketTrace `json:"trace,omitempty"`
	// SpawnedBy names the SDK run that launched the harness (eng spec
	// spawned-harness-subagent §3), spooled for the collector, which stamps
	// the record into the parent's trace session and never forwards it as
	// itself.
	SpawnedBy *spoolSpawnedBy `json:"spawned_by,omitempty"`
}

// ArgsEncrypter encrypts canonical args JSON to the organization's audit keys.
// Both results are empty when there is no usable key. It runs before the caller
// gets its decision, so it must not block on the network.
type ArgsEncrypter func(canonicalJSON []byte) (ciphertext string, recipientKeyIDs []string)

// SessionKeychain provides CLI login token storage and verification.
type SessionKeychain interface {
	// Token returns the Kei CLI login token from the OS keychain.
	Token() (string, error)
	// Verify checks the token with the Kei API whoami endpoint and returns the
	// user's identity.
	Verify(ctx context.Context, token string) (userID string, err error)
}

type LocalPDP struct {
	cfg               PolicyConfig
	Sessions          *pdp.Sessions
	evaluator         atomic.Pointer[pdp.Evaluator]
	identity          atomic.Pointer[Identity]
	modelMetadata     atomic.Pointer[modelProfileSnapshot]
	identityRefreshMu sync.Mutex
	identityResolver  func(context.Context) (*Identity, error)
	emit              EmitAuditFunc
	encryptArgs       ArgsEncrypter
	keychain          SessionKeychain

	// creds is the credential-release client template. Linked user sessions
	// share one store per installation and user in credentialCache.
	creds                     *credrelease.Store
	credentialCacheMu         sync.Mutex
	credentialCache           map[credentialCacheKey]*credentialCacheEntry
	sessionCredentialEntries  sync.Map
	sessionCredentialStatuses sync.Map
	// secrets holds shared opaque_ref connector credentials in memory
	// (HAI-1071); see connector_secrets.go.
	secretsMu                      sync.Mutex
	secrets                        *invoke.SecretCache
	stopSecrets                    context.CancelFunc
	secretsDigest                  string
	sessionCreds                   sync.Map
	runner                         http.Handler
	toolRegistrar                  ToolRegistrar
	mcpManifestRegistrar           mcpManifestSubmitter
	modelConfigHandler             http.Handler
	firstPartyDiagnostics          diagnostics.FirstPartyToolOutcomeRecorder
	firstPartyDecisions            diagnostics.FirstPartyDecisionRecorder
	piRunLifecycle                 diagnostics.PiRunLifecycleRecorder
	processSpawnHandles            *diagnostics.ProcessSpawnHandles
	firstPartyTrace                *sessionid.Resolver
	firstPartyStatusMu             sync.Mutex
	firstPartyStartedAt            time.Time
	firstPartyReceived             atomic.Uint64
	firstPartyLastReceive          atomic.Int64
	firstPartyLocalOptOut          bool
	firstPartyCredentialConfigured bool
	stopSweep                      chan struct{}
	closeOnce                      sync.Once
	ownerMu                        sync.RWMutex
	ownerID                        string
	ownerBundleDigest              string
	tokenlessOwnerSession          bool
	ownerUnavailable               bool
	// endHooks run after a named session detaches from the shared credential cache.
	endHooksMu sync.Mutex
	endHooks   []func(id string)
	// exportable is the KEI_EXPORTABLE_SERVICE_PRINCIPALS allow-list for
	// POST /v1/session:subjectToken; empty refuses every request.
	exportable exportablePrincipals
	// catalogFeatures is the catalog's advertised contract features (see
	// CatalogFeatures). The socket sends nothing a catalog would reject.
	catalogFeatures FeatureSource
	// identityAnswers are the control plane's answers to identity requests.
	identityAnswers *IdentityAnswers
	// sessionBlocks reports missing connector logins; nil reports nothing.
	sessionBlocks *SessionBlockReporter
}

// SetCatalogFeatures points the socket at the catalog's advertised contract
// features. A nil source advertises nothing.
func (l *LocalPDP) SetCatalogFeatures(fs FeatureSource) {
	l.catalogFeatures = fs
}

// SetIdentityAnswers gives the socket the control plane's own answers. A nil
// source leaves it with the identity from SetIdentity.
func (l *LocalPDP) SetIdentityAnswers(answers *IdentityAnswers) {
	l.identityAnswers = answers
}

func NewLocalPDP(cfg PolicyConfig, emit EmitAuditFunc) *LocalPDP {
	l := &LocalPDP{cfg: cfg, Sessions: pdp.NewSessions(), emit: emit, stopSweep: make(chan struct{}), firstPartyStartedAt: time.Now().UTC(), processSpawnHandles: diagnostics.NewProcessSpawnHandles()}
	if cfg != nil && cfg.ControlPlaneURL() != "" {
		client := &runtimeClient{baseURL: strings.TrimRight(cfg.ControlPlaneURL(), "/"), client: runtimetoken.NewHTTPClient(15 * time.Second)}
		l.toolRegistrar = runtimeToolRegistrar{client: client}
		l.mcpManifestRegistrar = client
	}
	// A named session's credentials go with it, however it ends.
	l.Sessions.OnEnd(l.sessionEnded)
	// A session recycled by max-age also emits a lifecycle event.
	l.Sessions.OnRecycle(func(id string) {
		_ = AppendLifecycleEvent(cfg.PolicyAuditPath(), cfg.PolicyAuditMaxBytes(), LifecycleEvent{
			EventType:  "session_recycled",
			ObservedAt: time.Now().UTC(),
			Attrs:      map[string]string{"session_id": id},
		})
	})
	return l
}

// SetSessionIdleTTL sets how long a named session lives without use
// (KEI_SESSION_IDLE_TTL). The default session never expires.
func (l *LocalPDP) SetSessionIdleTTL(d time.Duration) { l.Sessions.SetIdleTTL(d) }

// SetSessionNow replaces the session time source (for tests). A nil fn
// panics on use.
func (l *LocalPDP) SetSessionNow(fn func() time.Time) { l.Sessions.SetNow(fn) }

// SetTokenlessOwnerSession controls tokenless access on the owner-only socket.
func (l *LocalPDP) SetTokenlessOwnerSession(enabled bool) {
	l.ownerMu.Lock()
	l.tokenlessOwnerSession = enabled
	if enabled && l.ownerID == "" {
		l.ownerUnavailable = true
	}
	if !enabled {
		l.endOwnerSessionLocked()
		l.releaseOwnerSecretsLocked()
		l.ownerUnavailable = false
	}
	l.ownerMu.Unlock()
}

func (l *LocalPDP) reconcileOwnerSession() {
	l.ownerMu.Lock()
	if !l.tokenlessOwnerSession {
		l.ownerMu.Unlock()
		return
	}
	e := l.evaluator.Load()
	if e == nil {
		l.endOwnerSessionLocked()
		l.ownerUnavailable = true
		l.releaseOwnerSecretsLocked()
		l.ownerMu.Unlock()
		return
	}
	status, err := e.BundleStatus()
	if err != nil {
		// A transient status read must not invalidate a still-live owner session.
		l.ownerMu.Unlock()
		return
	}
	bundleSubject, ok := e.BundleInstallationSubject()
	if !ok {
		l.endOwnerSessionLocked()
		l.ownerUnavailable = true
		l.releaseOwnerSecretsLocked()
		l.ownerMu.Unlock()
		return
	}
	if l.ownerID != "" && l.ownerBundleDigest == status.BundleDigest && l.Sessions.Exists(l.ownerID) {
		l.ownerMu.Unlock()
		return
	}
	// Replace the pinned owner session only when the verified bundle changes.
	// Recreating it on every poll races with headerless socket requests that
	// have already been bound to the previous owner session ID.
	l.endOwnerSessionLocked()
	// The owner session's policy principal comes from the installation subject.
	// Credential release, when enabled, still requires user evidence: reuse a
	// matching linked identity's subject token from this fresh verified bundle.
	// Never infer credentials from the installation token or from a caller.
	sub := pdp.Subject{UserID: bundleSubject.UserID, Email: bundleSubject.Email, Groups: bundleSubject.Groups, Status: pdp.StatusLinked, Source: "installation_owner", ExternalID: bundleSubject.UserID}
	if linked, ok := e.LookupLinkedUser(bundleSubject.UserID); ok {
		sub.Token = linked.SubjectToken
	}
	id, err := l.Sessions.CreatePinned(sub)
	if err != nil {
		l.ownerUnavailable = true
		l.releaseOwnerSecretsLocked()
		l.ownerMu.Unlock()
		return
	}
	l.ownerID = id
	l.ownerBundleDigest = status.BundleDigest
	l.ownerUnavailable = false
	l.attachCredentialStore(id, sub)
	if !l.Sessions.Exists(id) {
		l.dropSessionCredentials(id)
		l.ownerID = ""
		l.ownerBundleDigest = ""
		l.ownerUnavailable = true
		l.releaseOwnerSecretsLocked()
		l.ownerMu.Unlock()
		return
	}
	l.ownerMu.Unlock()
	if l.creds != nil {
		// Don't hold the socket-binding lock during the bounded I11 request.
		// A concurrent bundle refresh ends this session and flushes a late load.
		l.loadCredentials(context.Background(), id, sub)
	}
	l.prefetchSharedSecrets(context.Background(), ownerSecretHolder)
}

func (l *LocalPDP) endOwnerSessionLocked() {
	if l.ownerID != "" {
		l.Sessions.EndID(l.ownerID)
		l.ownerID = ""
	}
	l.ownerBundleDigest = ""
}

// releaseOwnerSecretsLocked releases the owner session's hold on the shared
// connector credentials when the owner session stops being available (not
// when it is only recreated by a refresh).
func (l *LocalPDP) releaseOwnerSecretsLocked() {
	l.releaseSharedSecrets(ownerSecretHolder)
}

// SweepSessions ends idle named sessions until ctx is done or Close. The
// serve daemon runs it; idle sessions also end when next used.
func (l *LocalPDP) SweepSessions(ctx context.Context) {
	every := min(l.Sessions.IdleTTL()/2, time.Minute)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.stopSweep:
			return
		case <-t.C:
			if ended := l.Sessions.Sweep(); len(ended) > 0 {
				slog.Info("sessions_expired", "count", len(ended))
			}
			if purged := l.purgeIdleCredentialCache(time.Now()); purged > 0 {
				slog.Info("user_credential_cache_expired", "count", purged)
			}
		}
	}
}

// idleTTLSeconds is the idle TTL in whole seconds, rounded up so it is
// never reported as zero.
func (l *LocalPDP) idleTTLSeconds() int64 {
	return int64((l.Sessions.IdleTTL() + time.Second - 1) / time.Second)
}

// SetArgsEncrypter sets how shell commands are encrypted for decision records.
// Without one, records carry only the caller's args digest. Call it before
// serving.
func (l *LocalPDP) SetArgsEncrypter(encrypt ArgsEncrypter) { l.encryptArgs = encrypt }

// encryptShellCommand returns the record's ciphertext of a shell command, as
// the args JSON {"command": ...}. There is no plaintext fallback: without a
// usable key both results are empty and the command is not recorded.
func (l *LocalPDP) encryptShellCommand(command string) (ciphertext string, recipientKeyIDs []string) {
	if command == "" || l.encryptArgs == nil {
		return "", nil
	}
	var args bytes.Buffer
	enc := json.NewEncoder(&args)
	enc.SetEscapeHTML(false) // keep && and > readable once decrypted
	if err := enc.Encode(map[string]string{"command": command}); err != nil {
		return "", nil
	}
	return l.encryptArgs(bytes.TrimSpace(args.Bytes()))
}

func (l *LocalPDP) SetKeychain(k SessionKeychain) { l.keychain = k }

// SetCredentialStore turns on session credential release
// (KEI_CREDENTIAL_RELEASE=identity): linked named sessions and the tokenless
// owner session fetch credentials only from subject tokens in verified bundle
// identities. Each session has its own store and every session end flushes it.
// Without a store (legacy) sessions hold no credentials.
func (l *LocalPDP) SetCredentialStore(store *credrelease.Store) { l.creds = store }

// errCredentialReleaseOff is returned by UseCredential in legacy mode.
var errCredentialReleaseOff = errors.New("session credential release is not enabled")
var errCredentialAccountModelUnsupported = errors.New("tool-bound credential release requires a shared account model")
var errCredentialAudienceMismatch = errors.New("tool-bound credential does not match its requested audience")

// UseCredential runs fn with the credential for provider held by session id
// (DefaultSession for the legacy default session) for subject (a user id),
// inside the daemon. It is the only way to reach a held
// credential; no socket route returns one, and a session can reach only its
// own. See credrelease.Store.Use.
func (l *LocalPDP) UseCredential(ctx context.Context, id, subject, provider string, fn func(token string) error) error {
	if l.creds == nil {
		return errCredentialReleaseOff
	}
	store := l.credentialStore(id)
	if store == nil {
		return &credrelease.DeniedError{Provider: provider, Reason: credrelease.ReasonNoSession}
	}
	return store.Use(ctx, subject, provider, fn)
}

// useProviderCredential runs fn with the subject's own, unexpired credential
// for a built-in provider, to hand out on credentials:release.
func (l *LocalPDP) useProviderCredential(ctx context.Context, id, subject, provider string, fn func(credrelease.ProviderCredential) error) error {
	if l.creds == nil {
		return errCredentialReleaseOff
	}
	store := l.credentialStore(id)
	if store == nil {
		return &credrelease.DeniedError{Provider: provider, Reason: credrelease.ReasonNoSession}
	}
	return store.UseProvider(ctx, subject, provider, fn)
}

// UseConnectorCredential runs fn with the credential session id holds for
// subject, one connector and one resource. fn's error
// is returned unchanged.
func (l *LocalPDP) UseConnectorCredential(ctx context.Context, id, subject, connectorID, resource string, fn func(credrelease.ConnectorCredential) error) error {
	if l.creds == nil {
		return errCredentialReleaseOff
	}
	store := l.credentialStore(id)
	if store == nil {
		return &credrelease.DeniedError{Provider: connectorID, Reason: credrelease.ReasonNoSession}
	}
	return store.UseConnector(ctx, subject, connectorID, resource, fn)
}

// DropConnectorCredential forgets session id's credential for one connector
// and resource after the upstream rejected it.
func (l *LocalPDP) DropConnectorCredential(id, connectorID, resource string) {
	if store := l.credentialStore(id); store != nil {
		store.DropConnector(connectorID, resource)
	}
}

// credentialStore is session id's credential store, or nil.
func (l *LocalPDP) credentialStore(id string) *credrelease.Store {
	if id == pdp.DefaultSession {
		return nil
	}
	if v, ok := l.sessionCreds.Load(id); ok {
		if entryValue, exists := l.sessionCredentialEntries.Load(id); exists {
			entry := entryValue.(*credentialCacheEntry)
			entry.mu.Lock()
			entry.lastUsed = time.Now()
			entry.mu.Unlock()
		}
		return v.(*credrelease.Store)
	}
	return nil
}

// flushSession zeroes credentials for a revoked session and removes its
// shared user cache entry. Other active sessions for that user are revoked by
// the same reconciliation and must not retain a credential copy.
func (l *LocalPDP) flushSession(id string) {
	v, ok := l.sessionCreds.Load(id)
	if !ok {
		l.dropSessionCredentials(id)
		return
	}
	store := v.(*credrelease.Store)
	var sharedEntry *credentialCacheEntry
	l.credentialCacheMu.Lock()
	for key, entry := range l.credentialCache {
		if entry.store == store {
			sharedEntry = entry
			delete(l.credentialCache, key)
		}
	}
	l.credentialCacheMu.Unlock()
	if sharedEntry != nil {
		sharedEntry.mu.Lock()
		sharedEntry.store.Flush()
		sharedEntry.status = ""
		sharedEntry.tokenDigest = [32]byte{}
		sharedEntry.mu.Unlock()
	} else {
		store.Flush()
	}
	l.sessionCreds.Range(func(k, candidate any) bool {
		if candidate.(*credrelease.Store) == store {
			l.dropSessionCredentials(k.(string))
		}
		return true
	})
}

// dropSessionCredentials detaches an ended chat from its user cache. The
// installation/user cache deliberately survives idle session sweeps so the
// next chat does not need another credential-release round trip.
func (l *LocalPDP) dropSessionCredentials(id string) {
	if value, ok := l.sessionCredentialEntries.LoadAndDelete(id); ok {
		entry := value.(*credentialCacheEntry)
		entry.mu.Lock()
		if entry.activeSessions > 0 {
			entry.activeSessions--
		}
		entry.lastUsed = time.Now()
		if !entry.shared {
			entry.store.Flush()
			entry.status = ""
			entry.tokenDigest = [32]byte{}
		}
		entry.mu.Unlock()
	} else if storeValue, ok := l.sessionCreds.Load(id); ok {
		// Preserve the old flush guarantee for session stores attached directly
		// by legacy callers that do not have a cache-entry record.
		storeValue.(*credrelease.Store).Flush()
	}
	l.sessionCreds.Delete(id)
	l.sessionCredentialStatuses.Delete(id)
}

// OnSessionEnd registers fn to run, once per named session, when the session
// ends for any reason, after its credential-store reference is detached. fn
// runs on the ending goroutine and must not block.
func (l *LocalPDP) OnSessionEnd(fn func(id string)) {
	l.endHooksMu.Lock()
	defer l.endHooksMu.Unlock()
	l.endHooks = append(l.endHooks, fn)
}

func (l *LocalPDP) sessionEnded(id string) {
	l.dropSessionCredentials(id)
	l.releaseSharedSecrets(id)
	l.endHooksMu.Lock()
	hooks := append([]func(string){}, l.endHooks...)
	l.endHooksMu.Unlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// SetCommandRunner serves POST /v1/commands:run with h: native
// CLI tools for Unix/local-process harnesses (Claude Code, Codex, opencode via
// `kei-proxy run -- <cmd>`), spawned by this daemon with the session-held
// credentials injected only into the child's environment, behind the
// socket's config and runtime-token checks. Without one the route is not
// served.
func (l *LocalPDP) SetCommandRunner(h http.Handler) { l.runner = h }

// SetToolRegistrar configures POST /v1/tools:register. Without a registrar,
// the route remains fail closed and reports that tool registration is unavailable.
func (l *LocalPDP) SetToolRegistrar(registrar ToolRegistrar) { l.toolRegistrar = registrar }

// SetModelConfigHandler serves GET /v1/model-config with h:
// returns the runtime's assigned model profile as a config source (model,
// endpoint, credential) for the harness. Without one the route is not served.
func (l *LocalPDP) SetModelConfigHandler(h http.Handler) { l.modelConfigHandler = h }

// AuthorizeConnector decides a connector call with the local PDP and the
// session subject, and returns the runtime identity it was decided under.
// Before the identity resolves, every call denies policy_bundle_missing. The
// error is non-nil only when ctx is done.
func (l *LocalPDP) AuthorizeConnector(ctx context.Context, req pdp.Request) (pdp.ConnectorGrant, *Identity, error) {
	l.refreshIdentityForBundle(ctx)
	e, id := l.evaluator.Load(), l.identity.Load()
	if e == nil || id == nil {
		sub, hasSession := l.Sessions.Get(req.Session)
		if req.Session != pdp.DefaultSession && !hasSession {
			return pdp.ConnectorGrant{Decision: pdp.Decision{ReasonCode: pdp.ReasonSessionNotFound, DenySource: "identity", Reason: "the session does not exist or has ended"}}, nil, ctx.Err()
		}
		g := pdp.ConnectorGrant{Decision: pdp.Decision{ReasonCode: pdp.ReasonPolicyBundleMissing, DenySource: "runtime_state", Reason: "runtime identity is not resolved yet", BundleState: "cold"}}
		if hasSession {
			g.Decision.AuditSubject = typedSubject(sub)
			g.Decision.AuditSubjectSource = pdp.SubjectSourceFor(sub)
			sub.Token, sub.Enrollment = "", nil
			g.Subject, g.HasSession = sub, true
		}
		return g, nil, ctx.Err()
	}
	trustedAgent := l.trustedAgentIDForSession(req.Session)
	if req.AgentID != "" && req.AgentID != trustedAgent {
		code, reason := pdp.ReasonCode("agent_mismatch"), "the request agent does not match the session's assigned agent"
		if trustedAgent == "" {
			code, reason = "agent_not_assigned", "the session has no assigned Kei agent"
		}
		return pdp.ConnectorGrant{Decision: pdp.Decision{ReasonCode: code, DenySource: "identity", Reason: reason, BundleState: "ready"}}, id, ctx.Err()
	}
	if trustedAgent != "" {
		req.AgentID = trustedAgent
	}
	g, err := e.EvaluateConnector(ctx, req)
	return g, id, err
}

// AuditScope returns the installation's org, workspace and installation ids
// for audit records ("" before the identity resolves).
func (l *LocalPDP) AuditScope() (orgID, workspaceID, installationID string) {
	id := l.identity.Load()
	if id == nil {
		return "", "", ""
	}
	if id.WorkspaceID != nil {
		workspaceID = *id.WorkspaceID
	}
	return id.OrgID, workspaceID, id.ID
}

// Close stops the session sweeper and flushes every held session
// credential. The serve daemon calls it on exit.
func (l *LocalPDP) Close() {
	l.closeOnce.Do(func() { close(l.stopSweep) })
	l.flushCredentials()
	l.stopConnectorSecrets()
}

// flushCredentials flushes every held user and session credential.
func (l *LocalPDP) flushCredentials() {
	if l.creds != nil {
		l.creds.Flush()
	}
	l.flushConnectorSecrets()
	l.credentialCacheMu.Lock()
	entries := make([]*credentialCacheEntry, 0, len(l.credentialCache))
	for key, entry := range l.credentialCache {
		entries = append(entries, entry)
		delete(l.credentialCache, key)
	}
	l.credentialCacheMu.Unlock()
	for _, entry := range entries {
		entry.mu.Lock()
		entry.store.Flush()
		entry.status = ""
		entry.tokenDigest = [32]byte{}
		entry.mu.Unlock()
	}
	l.sessionCreds.Range(func(k, _ any) bool {
		l.dropSessionCredentials(k.(string))
		return true
	})
}

const firstPartyDiagnosticsPolicyMaxAge = 10 * time.Minute

// FirstPartyDiagnosticsEnabled returns the freshest control-plane eligibility
// snapshot held by the daemon. Missing or expired snapshots fail closed.
func (l *LocalPDP) FirstPartyDiagnosticsEnabled() bool {
	identity := l.identity.Load()
	if identity == nil || identity.DiagnosticsPolicyFetchedAt.IsZero() || time.Since(identity.DiagnosticsPolicyFetchedAt) > firstPartyDiagnosticsPolicyMaxAge {
		return false
	}
	return identity.FirstPartyDiagnosticsEnabled
}

// SetFirstPartyDiagnosticsRecorder installs the daemon-owned optional sink.
// It is set before the socket listener starts and never changed afterward.
func (l *LocalPDP) SetFirstPartyDiagnosticsRecorder(recorder diagnostics.FirstPartyToolOutcomeRecorder) {
	l.firstPartyDiagnostics = recorder
}

// SetFirstPartyTraceResolver gives first-party diagnostics read-only access to
// the trace session map. The resolver stays the single writer: diagnostics
// paths only look up sessions the collector already stamped, and a miss
// resolves to no trace attributes, never to a mint.
func (l *LocalPDP) SetFirstPartyTraceResolver(resolver *sessionid.Resolver) {
	l.firstPartyTrace = resolver
}

// SetFirstPartyDecisionRecorder installs the daemon-owned decision sink. Only
// the daemon produces decision records; hooks never send them.
func (l *LocalPDP) SetFirstPartyDecisionRecorder(recorder diagnostics.FirstPartyDecisionRecorder) {
	l.firstPartyDecisions = recorder
}

// firstPartyHarnessFor resolves the harness name a first-party decision or
// check-error record carries: the caller's harness metadata when it names a
// first-party harness, else the MCP framework field. Anything else — including
// unknown harness tokens — resolves to no record at all.
func firstPartyHarnessFor(req socketAuthorizeRequest) (diagnostics.Harness, bool) {
	if req.Caller != nil && req.Caller.Harness != nil {
		if h := diagnostics.Harness(*req.Caller.Harness); diagnostics.ValidFirstPartyHarness(h) {
			return h, true
		}
	}
	if h := diagnostics.Harness(req.Framework); diagnostics.ValidFirstPartyHarness(h) {
		return h, true
	}
	return "", false
}

// firstPartyDecisionToolName picks the tool name a decision record carries.
// Connector-class decisions audit as connector:<id>/<capability>; the slash is
// outside the bounded tool-name shape, so those records ship without
// kei.tool.name rather than with an unsendable value.
func firstPartyDecisionToolName(req socketAuthorizeRequest) string {
	toolName := req.Tool
	if toolName == "" && req.Connector != nil {
		toolName = "connector:" + req.Connector.ConnectorID + "/" + req.Connector.Capability
	}
	if !diagnostics.ValidFirstPartyToolName(toolName) {
		return ""
	}
	return toolName
}

// recordFirstPartyPolicyDecision ships the bounded projection of one completed
// authorize decision. The decision mapping mirrors the audit event exactly:
// unmatched wins over allow, otherwise allow, otherwise deny.
func (l *LocalPDP) recordFirstPartyPolicyDecision(req socketAuthorizeRequest, d pdp.Decision, unmatched bool) {
	if l.firstPartyDecisions == nil || !l.FirstPartyDiagnosticsEnabled() {
		return
	}
	harness, ok := firstPartyHarnessFor(req)
	if !ok {
		return
	}
	decision := "deny"
	switch {
	case unmatched && (d.ReasonCode == pdp.ReasonNoMatchingPolicy || d.Unparsed):
		decision = "unmatched"
	case d.Allow:
		// The shared decision word, not a literal: the static architecture guard
		// bans a bare permit string in non-test Go.
		decision = policybundle.DecisionPermit
	}
	l.firstPartyDecisions.RecordDecisionLog(diagnostics.FirstPartyDecision{
		Harness:    harness,
		ToolName:   firstPartyDecisionToolName(req),
		Decision:   decision,
		ReasonCode: string(d.ReasonCode),
		DenySource: d.DenySource,
		SyntaxCode: authorizeSyntaxCode(d),
	})
}

// recordFirstPartyPolicyCheckError ships the bounded check-error record for an
// authorize call whose policy decision could not be made.
func (l *LocalPDP) recordFirstPartyPolicyCheckError(req socketAuthorizeRequest) {
	if l.firstPartyDecisions == nil || !l.FirstPartyDiagnosticsEnabled() {
		return
	}
	harness, ok := firstPartyHarnessFor(req)
	if !ok {
		return
	}
	l.firstPartyDecisions.RecordPolicyCheckErrorLog(harness, firstPartyDecisionToolName(req))
}

// firstPartyTraceRef resolves the trace IDs for a record's session. The
// session reference a hook presents is the raw ks_ token it was launched with.
// Hooks have no agent-run context of their own: the root run ships when the
// collector already recorded one, and the parent run stays unset.
func (l *LocalPDP) firstPartyTraceRef(sessionID string) diagnostics.TraceRef {
	if l.firstPartyTrace == nil || sessionID == "" {
		return diagnostics.TraceRef{}
	}
	s, ok := l.firstPartyTrace.Lookup(sessionid.Request{KSToken: sessionID})
	if !ok {
		return diagnostics.TraceRef{}
	}
	ref := diagnostics.TraceRef{SessionID: s.TraceSessionID.String()}
	if run, ok := l.firstPartyTrace.LookupRun(s.TraceSessionID, sessionid.RootRun); ok {
		ref.AgentRunID = run.String()
	}
	return ref
}

func (l *LocalPDP) handleDiagnosticsConfig(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		FirstPartyDiagnosticsEnabled bool `json:"first_party_diagnostics_enabled"`
	}{FirstPartyDiagnosticsEnabled: l.FirstPartyDiagnosticsEnabled()})
}

func (l *LocalPDP) SetIdentity(identity *Identity) {
	if identity == nil || identity.WorkspaceID == nil {
		return
	}
	e, err := pdp.New(l.cfg.PolicyStateDir(), pdp.Audience{InstallationID: identity.ID, OrgID: identity.OrgID, WorkspaceID: *identity.WorkspaceID}, l.Sessions)
	if err != nil {
		slog.Error("local policy evaluator unavailable; socket authorize denies", "error", err)
		return
	}
	l.identity.Store(identity)
	l.evaluator.Store(e)
}

// SetIdentityResolver installs the daemon's control-plane identity lookup.
// It is used on demand when a bundle for the same installation has moved to
// another workspace since the evaluator was last built.
func (l *LocalPDP) SetIdentityResolver(resolve func(context.Context) (*Identity, error)) {
	l.identityRefreshMu.Lock()
	l.identityResolver = resolve
	l.identityRefreshMu.Unlock()
}

// refreshIdentityForBundle follows a workspace move without weakening the
// installation boundary. A bundle for another installation is never used to
// select a new identity; ordinary evaluator validation continues to fail it
// closed.
func (l *LocalPDP) refreshIdentityForBundle(ctx context.Context) {
	l.identityRefreshMu.Lock()
	defer l.identityRefreshMu.Unlock()
	current, evaluator, resolve := l.identity.Load(), l.evaluator.Load(), l.identityResolver
	if current == nil || current.WorkspaceID == nil || evaluator == nil || resolve == nil {
		return
	}
	status, err := evaluator.BundleStatus()
	if err != nil || status.Audience == nil {
		return
	}
	audience := status.Audience
	if audience.InstallationID != current.ID || audience.OrgID != current.OrgID || audience.WorkspaceID == *current.WorkspaceID {
		return
	}
	refreshed, err := resolve(ctx)
	if err != nil || refreshed == nil || refreshed.WorkspaceID == nil {
		return
	}
	if refreshed.ID != current.ID || refreshed.OrgID != current.OrgID || *refreshed.WorkspaceID != audience.WorkspaceID {
		return
	}
	l.SetIdentity(refreshed)
}

func (l *LocalPDP) AfterSync(err error) {
	e := l.evaluator.Load()
	if errors.Is(err, ErrInstallationRevoked) {
		l.ownerMu.Lock()
		l.endOwnerSessionLocked()
		l.ownerUnavailable = l.tokenlessOwnerSession
		l.ownerMu.Unlock()
		if e != nil {
			e.RevokeSession()
		} else {
			l.Sessions.End()
			l.Sessions.RevokeAll()
		}
		l.flushCredentials()
		return
	}
	if e == nil {
		l.ownerMu.Lock()
		l.endOwnerSessionLocked()
		l.releaseOwnerSecretsLocked()
		l.ownerUnavailable = l.tokenlessOwnerSession
		l.ownerMu.Unlock()
	}
	if e != nil {
		// Digest-based reconciliation preserves the live owner session after
		// failed refreshes while its verified bundle remains usable. If the
		// bundle expires or becomes invalid, it tears the owner session down and
		// releases its secret-cache hold.
		l.reconcileOwnerSession()
		// Each session is reconciled on its own; only revoked ones flush.
		for _, id := range e.ReconcileSessions() {
			l.flushSession(id)
		}
	}
	if sub, ok := l.Sessions.Current(); !ok || sub.Status != pdp.StatusLinked {
		l.flushSession(pdp.DefaultSession)
	}
	// A changed bundle refreshes shared connector credentials at once and
	// drops those of removed or re-pointed connectors.
	l.syncSecretConnectors()
}

func (l *LocalPDP) NewHandler(next http.Handler, checkConfig func() error, checkAuth func(*http.Request) bool) http.Handler {
	return l.newHandler(next, checkConfig, checkAuth, false)
}

// NewSocketHandler is for the owner-only Unix socket listener only. It allows
// unauthenticated POST /v1/authorize, content-free diagnostics and process-span
// context routes, and a bounded telemetry status read, but never exposes
// enrollment claim URLs to callers that did not authenticate with the runtime
// token.
func (l *LocalPDP) NewSocketHandler(next http.Handler, checkConfig func() error, checkAuth func(*http.Request) bool) http.Handler {
	return l.newHandler(next, checkConfig, checkAuth, true)
}

func (l *LocalPDP) newHandler(next http.Handler, checkConfig func() error, checkAuth func(*http.Request) bool, allowUnauthenticatedAuthorize bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/authorize" && r.Method == http.MethodPost:
		case r.URL.Path == "/v1/session" && (r.Method == http.MethodPut || r.Method == http.MethodDelete || r.Method == http.MethodGet):
		case r.URL.Path == "/v1/policy-bundle/status" && r.Method == http.MethodGet:
		case r.URL.Path == "/v1/commands:run" && r.Method == http.MethodPost && l.runner != nil:
		case r.URL.Path == "/v1/credentials:release" && r.Method == http.MethodPost && l.creds != nil:
		case r.URL.Path == "/v1/tools:register" && r.Method == http.MethodPost:
		case r.URL.Path == mcpManifestSyncPath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == "/v1/model-config" && r.Method == http.MethodGet && l.modelConfigHandler != nil:
		// Owner-only Unix socket only, token-authenticated, read-only.
		case r.URL.Path == agentConfigPath && r.Method == http.MethodGet && allowUnauthenticatedAuthorize:
		case r.URL.Path == "/v1/diagnostics/config" && r.Method == http.MethodGet && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.FirstPartyTelemetryStatusPath && r.Method == http.MethodGet && allowUnauthenticatedAuthorize:
		// Owner-only Unix socket only; this content-free reporter is tokenless
		// because the mode-0600 socket is the local caller boundary.
		case r.URL.Path == diagnostics.FirstPartyToolOutcomePath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.PiRunLifecyclePath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.ProcessSpawnMintPath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.ProcessSpawnConsumePath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.ProcessSpanStartPath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		case r.URL.Path == diagnostics.ProcessSpanEndPath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		// Owner-only Unix socket only, never a TCP listener, and always
		// token-authenticated (not a tokenless owner route).
		case r.URL.Path == subjectTokenPath && r.Method == http.MethodPost && allowUnauthenticatedAuthorize:
		default:
			next.ServeHTTP(w, r)
			return
		}
		if err := checkConfig(); err != nil {
			writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_not_configured", err.Error())
			return
		}
		authenticated := checkAuth(r)
		routeAllowsOwner := r.Method == http.MethodPost && (r.URL.Path == "/v1/authorize" || r.URL.Path == "/v1/credentials:release")
		l.ownerMu.RLock()
		ownerID, ownerEnabled, ownerUnavailable := l.ownerID, l.tokenlessOwnerSession, l.ownerUnavailable
		l.ownerMu.RUnlock()
		unauthenticatedOwner := allowUnauthenticatedAuthorize && routeAllowsOwner && ownerEnabled && ownerID != "" && !authenticated && session.FromRequest(r) == pdp.DefaultSession
		localManifestSync := allowUnauthenticatedAuthorize && r.Method == http.MethodPost && r.URL.Path == mcpManifestSyncPath && !authenticated
		localDiagnostics := allowUnauthenticatedAuthorize && r.Method == http.MethodPost && (r.URL.Path == diagnostics.FirstPartyToolOutcomePath || r.URL.Path == diagnostics.PiRunLifecyclePath || r.URL.Path == diagnostics.ProcessSpawnMintPath || r.URL.Path == diagnostics.ProcessSpawnConsumePath || r.URL.Path == diagnostics.ProcessSpanStartPath || r.URL.Path == diagnostics.ProcessSpanEndPath) && !authenticated
		localTelemetryStatus := allowUnauthenticatedAuthorize && r.Method == http.MethodGet && r.URL.Path == diagnostics.FirstPartyTelemetryStatusPath && !authenticated
		if !authenticated && !unauthenticatedOwner && !localManifestSync && !localDiagnostics && !localTelemetryStatus && !(allowUnauthenticatedAuthorize && ownerEnabled && routeAllowsOwner && !authenticated && ownerUnavailable) {
			writeRuntimeError(w, http.StatusUnauthorized, "invalid_runtime_token", "runtime authentication failed")
			return
		}
		if unauthenticatedOwner {
			r = r.Clone(r.Context())
			r.Header = r.Header.Clone()
			session.SetHeader(r, ownerID)
		} else if !authenticated && ownerUnavailable && !localDiagnostics && !localTelemetryStatus {
			writeRuntimeError(w, http.StatusForbidden, "owner_subject_unavailable", "the installation owner subject is unavailable in the current v2 bundle")
			return
		}
		switch {
		case r.URL.Path == "/v1/authorize":
			l.handleAuthorize(w, r, authenticated)
		case r.URL.Path == "/v1/policy-bundle/status":
			l.handlePolicyBundleStatus(w)
		// The credentialed route runs inside this serve daemon with the
		// session-held credentials, which never leave it: commands:run spawns
		// native CLI tools (gh, git, ...) for Unix/local-process harnesses
		// such as Claude Code, Codex and opencode, via `kei-proxy run -- <cmd>`.
		case r.URL.Path == "/v1/commands:run":
			l.runner.ServeHTTP(w, r)
		case r.URL.Path == "/v1/tools:register":
			l.handleToolRegistration(w, r)
		case r.URL.Path == mcpManifestSyncPath:
			l.handleMCPManifestSync(w, r)
		case r.URL.Path == "/v1/credentials:release":
			l.handleCredentialRelease(w, r)
		case r.URL.Path == "/v1/model-config":
			l.modelConfigHandler.ServeHTTP(w, r)
		case r.URL.Path == agentConfigPath:
			l.handleAgentConfig(w)
		case r.URL.Path == "/v1/diagnostics/config":
			l.handleDiagnosticsConfig(w)
		case r.URL.Path == diagnostics.FirstPartyTelemetryStatusPath && allowUnauthenticatedAuthorize:
			l.handleTelemetryStatus(w)
		case r.URL.Path == diagnostics.FirstPartyToolOutcomePath:
			l.handleFirstPartyToolOutcome(w, r)
		case r.URL.Path == diagnostics.PiRunLifecyclePath:
			l.handlePiRunLifecycle(w, r)
		case r.URL.Path == diagnostics.ProcessSpawnMintPath:
			l.handleProcessSpawnMint(w, r)
		case r.URL.Path == diagnostics.ProcessSpawnConsumePath:
			l.handleProcessSpawnConsume(w, r)
		case r.URL.Path == diagnostics.ProcessSpanStartPath:
			l.handleProcessSpanStart(w, r)
		case r.URL.Path == diagnostics.ProcessSpanEndPath:
			l.handleProcessSpanEnd(w, r)
		case r.URL.Path == subjectTokenPath:
			l.handleSubjectToken(w, r)
		case r.Method == http.MethodPut:
			l.handleSessionStart(w, r)
		case r.Method == http.MethodGet:
			l.handleSessionGet(w, r)
		default:
			l.handleSessionEnd(w, r)
		}
	})
}

func (l *LocalPDP) handleFirstPartyToolOutcome(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	var request diagnostics.FirstPartyToolOutcomeRequest
	if err := decodeSocketJSONLimit(w, r, &request, 512); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	event, ok := request.ToolOutcome()
	if !ok {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	l.firstPartyReceived.Add(1)
	l.firstPartyLastReceive.Store(time.Now().UTC().UnixNano())
	if l.FirstPartyDiagnosticsEnabled() && l.firstPartyDiagnostics != nil {
		trace := l.firstPartyTraceRef(session.FromRequest(r))
		if request.TraceSessionID != "" {
			trace = diagnostics.TraceRef{}
			if resolver, ok := l.piRunLifecycle.(diagnostics.PiRunTraceResolver); ok {
				trace, _ = resolver.ResolveActivePiRun(request.TraceSessionID, request.AgentRunID)
			}
		}
		l.firstPartyDiagnostics.RecordToolOutcomeLog(event, trace)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (l *LocalPDP) handlePiRunLifecycle(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" || r.Header.Get("Content-Type") != "application/json" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 512))
	if err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	event, ok := diagnostics.DecodePiRunEvent(body)
	if !ok {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_diagnostics_event", "invalid diagnostics event")
		return
	}
	if event.ProcessSpawnHandle != "" {
		// The one-use handle is correlation-only. Consume it before accepting
		// the lifecycle start, then re-resolve its parent against the exact
		// active runtime-owned trace/span and current socket session.
		resolver, resolverOK := l.piRunLifecycle.(diagnostics.ProcessSpawnParentResolver)
		parent, consumed := diagnostics.ProcessParentRef{}, false
		if l.processSpawnHandles != nil {
			parent, consumed = l.processSpawnHandles.Consume(event.ProcessSpawnHandle, session.FromRequest(r))
		}
		if resolverOK && consumed {
			active, activeOK := resolver.ResolveProcessParent(parent.TraceSessionID, parent.AgentRunID)
			if activeOK && active == parent {
				event.Parent = &parent
			}
		}
		// Never forward or retain the opaque carrier beyond this boundary.
		event.ProcessSpawnHandle = ""
	}
	if l.FirstPartyDiagnosticsEnabled() && l.piRunLifecycle != nil {
		l.piRunLifecycle.RecordPiRunLifecycle(event)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (l *LocalPDP) SetPiRunLifecycleRecorder(recorder diagnostics.PiRunLifecycleRecorder) {
	l.piRunLifecycle = recorder
}

func (l *LocalPDP) handleSessionEnd(w http.ResponseWriter, r *http.Request) {
	id := session.FromRequest(r)
	if !l.Sessions.EndID(id) {
		writeRuntimeError(w, http.StatusNotFound, string(pdp.ReasonSessionNotFound), "the session does not exist or has ended")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (l *LocalPDP) handleToolRegistration(w http.ResponseWriter, r *http.Request) {
	if l.cfg == nil || l.cfg.Token() == "" {
		writeRuntimeError(w, http.StatusServiceUnavailable, "runtime_credentials_unavailable", "runtime credentials are unavailable")
		return
	}
	if l.toolRegistrar == nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "tool_registration_unavailable", "tool registration is unavailable")
		return
	}
	var manifest ToolManifest
	if err := decodeSocketJSONLimit(w, r, &manifest, maxSocketToolManifestRequest); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_manifest", "invalid tool manifest JSON")
		return
	}
	if manifest.Schema != ToolManifestSchemaV3 && manifest.Schema != ToolManifestSchemaV4 {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_manifest", fmt.Sprintf("unsupported tool manifest schema: supported %s and %s, received %q", ToolManifestSchemaV3, ToolManifestSchemaV4, manifest.Schema))
		return
	}
	if len(manifest.Tools) == 0 {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_manifest", "tool manifest must contain at least one tool")
		return
	}
	if err := validateToolManifest(&manifest); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_manifest", "invalid tool manifest: "+err.Error())
		return
	}
	result, err := l.toolRegistrar.RegisterTools(r.Context(), l.cfg.Token(), &manifest)
	if err != nil {
		var syncErr *ToolSyncError
		if errors.As(err, &syncErr) && syncErr.StatusCode == http.StatusBadRequest {
			writeRuntimeError(w, http.StatusBadRequest, "tool_sync_error", syncErr.Error())
			return
		}
		writeRuntimeError(w, http.StatusBadGateway, "tool_sync_error", err.Error())
		return
	}
	if result == nil {
		writeRuntimeError(w, http.StatusBadGateway, "tool_sync_error", "catalog returned no sync counts")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

// handleSessionStart serves PUT /v1/session. A kei.session/v2 body creates a
// new named session and answers 201 with its id.
func (l *LocalPDP) handleSessionStart(w http.ResponseWriter, r *http.Request) {
	body, readErr := io.ReadAll(http.MaxBytesReader(w, r.Body, maxSocketRequest))
	if readErr != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	var req socketSessionRequest
	err := decodeSocketJSON(w, r, &req)
	if err != nil || req.Schema != sessionSchemaV2 {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "request must be a "+sessionSchemaV2+" object with no unknown fields")
		return
	}
	l.refreshIdentityForBundle(r.Context())
	selectedAgentID, assigned := l.resolveSessionAgent(req.AgentID)
	if !assigned {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "the selected agent is unavailable or not assigned to this runtime installation")
		return
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(body, &fields)
	_, hasPrincipalID := fields["service_principal_id"]
	_, hasPrincipalName := fields["service_principal_name"]
	if hasPrincipalID || hasPrincipalName {
		if hasPrincipalID == hasPrincipalName || req.ServicePrincipalID == "" && req.ServicePrincipalName == "" {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "exactly one non-empty service-principal selector is required")
			return
		}
		for _, forbidden := range []string{"user_id", "email", "status", "source", "external_id", "enrollment", "groups", "subject_token"} {
			if _, supplied := fields[forbidden]; supplied {
				writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "principal sessions do not accept caller-supplied identity fields")
				return
			}
		}
		if req.Schema != sessionSchemaV2 {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "service principals require a kei.session/v2 request")
			return
		}
		e := l.evaluator.Load()
		if selectedAgentID == "" || e == nil {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "the trusted agent identity is unavailable")
			return
		}
		var principal policybundle.ServicePrincipalIdentity
		var ok bool
		if hasPrincipalID {
			principal, ok = e.BundleServicePrincipalIdentity(req.ServicePrincipalID, selectedAgentID)
		} else {
			principal, ok = e.BundleServicePrincipalIdentityByName(req.ServicePrincipalName, selectedAgentID)
		}
		if !ok {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "service principal is missing, disabled, expired, or not bound to this agent")
			return
		}
		sub := pdp.Subject{AgentID: selectedAgentID, SubjectKind: "service_principal", UserID: principal.ServicePrincipalID, Groups: principal.Groups, Status: pdp.StatusLinked, Source: "cli", Token: principal.SubjectToken}
		id, err := l.Sessions.Create(sub)
		if err != nil {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", err.Error())
			return
		}
		l.attachCredentialStore(id, sub)
		credentialStatus := l.loadCredentials(r.Context(), id, sub)
		l.prefetchSharedSecrets(r.Context(), id)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		resp := l.newSessionResponse(id, selectedAgentID)
		resp.ServicePrincipalID, resp.SubjectType, resp.CredentialStatus = principal.ServicePrincipalID, "service_principal", credentialStatus
		_ = json.NewEncoder(w).Encode(resp)
		return
	}
	if req.UserID != "" || req.Email != "" || req.Status != "" || len(req.Enrollment) > 0 {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "the user_id/email/status fields are no longer supported; use source/external_id")
		return
	}
	if req.Source == "" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "a source is required")
		return
	}
	var sub pdp.Subject
	switch req.Source {
	case "cli":
		if l.keychain == nil {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "cli source not available")
			return
		}
		token, err := l.keychain.Token()
		if err != nil || token == "" {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "no cli login token found")
			return
		}
		userID, err := l.keychain.Verify(r.Context(), token)
		if err != nil {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "cli token verification failed: "+err.Error())
			return
		}
		sub = pdp.Subject{UserID: userID, Status: pdp.StatusLinked, Source: "cli", Token: token}
	default:
		if req.ExternalID == "" {
			writeRuntimeError(w, http.StatusBadRequest, "invalid_session", "external_id is required for source "+req.Source)
			return
		}
		e := l.evaluator.Load()
		if e == nil {
			sub = pdp.Subject{Status: pdp.StatusUnlinked}
		} else {
			sub = resolveBundleSubject(e, req.Source, req.ExternalID)
		}
	}
	sub.AgentID = selectedAgentID
	id, err := l.Sessions.Create(sub)
	if err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_session", err.Error())
		return
	}
	l.attachCredentialStore(id, sub)
	credentialStatus := l.loadCredentials(r.Context(), id, sub)
	l.prefetchSharedSecrets(r.Context(), id)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	resp := l.newSessionResponse(id, selectedAgentID)
	resp.UserID, resp.Status, resp.CredentialStatus = sub.UserID, string(sub.Status), credentialStatus
	_ = json.NewEncoder(w).Encode(resp)
}

func (l *LocalPDP) resolveSessionAgent(requested string) (string, bool) {
	identity := l.identity.Load()
	if requested != "" {
		return requested, identity != nil && identity.IsAgentAssigned(requested)
	}
	if identity == nil {
		return "", true
	}
	return identity.AgentID, true
}

// resolveBundleSubject looks up (source, external_id) in the evaluator's
// current bundle identities. When the identity is linked the returned subject
// carries the user id, linked status and subject token; otherwise it carries
// the identity's status (unlinked, pending, cross_workspace, revoked). An
// unknown or expired identity yields an unlinked subject.
func resolveBundleSubject(e *pdp.Evaluator, source, externalID string) pdp.Subject {
	id, ok := e.ResolveBundleIdentity(source, externalID)
	if !ok {
		return pdp.Subject{Status: pdp.StatusUnlinked}
	}
	sub := pdp.Subject{UserID: id.UserID, Status: pdp.Status(id.Status), Source: source, ExternalID: externalID}
	if sub.Status == pdp.StatusLinked {
		// The identity's ES256 subject token is the I11 subject evidence.
		sub.Token = id.SubjectToken
	}
	return sub
}

type socketSessionResponse struct {
	Schema             string `json:"schema"`
	SessionID          string `json:"session_id,omitempty"`
	AgentID            string `json:"agent_id,omitempty"`
	UserID             string `json:"user_id,omitempty"`
	ServicePrincipalID string `json:"service_principal_id,omitempty"`
	SubjectType        string `json:"subject_type,omitempty"`
	Status             string `json:"status,omitempty"`
	IdleTTLSeconds     int64  `json:"idle_ttl_seconds,omitempty"`
	CredentialStatus   string `json:"credential_status,omitempty"`
	// Trace is the session's trace position (eng spec spawned-harness-subagent
	// §4): this installation and the trace session the daemon's session map
	// holds for the caller's ks_ token, minted the first time the session
	// asks. An SDK reads it just before it spawns a harness and passes both
	// values to the child's environment. It is audit metadata, never a policy
	// input, and stays out when the catalog does not accept spawned runs.
	Trace *socketSessionTrace `json:"trace,omitempty"`
	// Features names what this runtime's socket accepts beyond the base
	// request schemas. Socket requests are decoded strictly, so an SDK sends
	// an optional field only when its feature is listed here.
	Features []string `json:"features"`
}

// socketSessionTrace is the trace position GET /v1/session returns for a
// session an SDK may spawn a harness from.
type socketSessionTrace struct {
	InstallationID string `json:"installation_id"`
	TraceSessionID string `json:"trace_session_id"`
}

// sessionFeatureTraceV1: POST /v1/authorize and /v1/credentials:release
// accept the optional trace object (socketTrace).
const sessionFeatureTraceV1 = "trace_v1"

// sessionFeatureSpawnedByV1: POST /v1/authorize and /v1/credentials:release
// accept the optional spawned_by object that ties a spawned harness's
// records to the parent trace session.
const sessionFeatureSpawnedByV1 = "spawned_by_v1"

// newSessionResponse is the part every response with a session object shares.
func (l *LocalPDP) newSessionResponse(id, agentID string) socketSessionResponse {
	return socketSessionResponse{
		Schema: sessionSchemaV2, SessionID: id, AgentID: agentID, IdleTTLSeconds: l.idleTTLSeconds(),
		Features: []string{sessionFeatureTraceV1, sessionFeatureSpawnedByV1},
	}
}

func (l *LocalPDP) handleSessionGet(w http.ResponseWriter, r *http.Request) {
	id := session.FromRequest(r)
	subject, ok := l.Sessions.Get(id)
	if !ok {
		writeRuntimeError(w, http.StatusNotFound, string(pdp.ReasonSessionNotFound), "the session does not exist or has ended")
		return
	}
	resp := l.newSessionResponse(id, subject.AgentID)
	if status, ok := l.sessionCredentialStatuses.Load(id); ok {
		resp.CredentialStatus = status.(string)
	}
	if subject.SubjectKind == "service_principal" {
		resp.ServicePrincipalID = subject.UserID
		resp.SubjectType = subject.SubjectKind
	} else {
		resp.UserID = subject.UserID
		resp.Status = string(subject.Status)
	}
	if tr, ok := l.sessionTrace(r.Context(), id); ok {
		resp.Trace = tr
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// sessionTrace resolves the session's trace position for GET /v1/session
// (eng spec spawned-harness-subagent §4). ok is false — the object stays out
// — when the catalog does not advertise spawned_runs_v1, there is no session
// map to resolve with, the control plane has not answered, or the session is
// the pinned owner session every tokenless caller shares. Right after the start
// it waits for the first answer, because the caller asks only once and the
// harness it spawns would never join. Resolve mints the
// trace session the first time the session asks, the way the collector would
// at its first stamped record; the ks key never moves.
func (l *LocalPDP) sessionTrace(ctx context.Context, id string) (*socketSessionTrace, bool) {
	if l.firstPartyTrace == nil || l.catalogFeatures == nil {
		return nil, false
	}
	l.ownerMu.RLock()
	owner := l.tokenlessOwnerSession && id == l.ownerID
	l.ownerMu.RUnlock()
	if owner {
		return nil, false
	}
	idn := l.identity.Load()
	if l.identityAnswers != nil {
		ctx, cancel := context.WithTimeout(ctx, maxFirstAnswerWait)
		defer cancel()
		idn = l.identityAnswers.Wait(ctx)
	}
	if idn == nil || idn.ID == "" || !l.catalogFeatures.Has(FeatureSpawnedRunsV1) {
		return nil, false
	}
	sess, err := l.firstPartyTrace.Resolve(sessionid.Request{KSToken: id})
	if err != nil {
		return nil, false
	}
	return &socketSessionTrace{InstallationID: idn.ID, TraceSessionID: sess.TraceSessionID.String()}, true
}

// maxFirstAnswerWait is how long GET /v1/session waits for the control plane's
// first answer.
const maxFirstAnswerWait = 2 * time.Second

type socketPolicyBundleStatus struct {
	Schema        string `json:"schema"`
	BundleSchema  string `json:"bundle_schema,omitempty"`
	BundleVersion int64  `json:"bundle_version,omitempty"`
	State         string `json:"state"`
}

// handlePolicyBundleStatus exposes only the locally stored bundle schema,
// version and state. It makes no control-plane call and returns no policy data.
func (l *LocalPDP) handlePolicyBundleStatus(w http.ResponseWriter) {
	result := socketPolicyBundleStatus{Schema: bundleStatusSchema, State: "cold"}
	if e := l.evaluator.Load(); e != nil {
		status, err := e.BundleStatus()
		result.State = string(status.State)
		if err == nil {
			result.BundleSchema, result.BundleVersion = status.BundleSchema, status.BundleVersion
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(result)
}

func (l *LocalPDP) handleAuthorize(w http.ResponseWriter, r *http.Request, includeEnrollment bool) {
	var req socketAuthorizeRequest
	if err := decodeSocketJSONLimit(w, r, &req, maxSocketPlanRequest); err != nil || req.Schema != authorizeRequestSchema {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "request must be a "+authorizeRequestSchema+" object with no unknown fields")
		return
	}
	if (req.Tool == "" && req.Connector == nil) || (req.Connector != nil && (req.Connector.ConnectorID == "" || req.Connector.Capability == "")) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "request needs a tool, connector, or tool with connector{connector_id, capability}")
		return
	}
	if (len(req.ToolContext) > 0 && len(req.ToolArgs) == 0) || (len(req.ToolArgs) > 0 && !l.isV2ConnectorTool(req.Tool)) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "tool_args and tool_context are only valid for a registered connector_binding tool")
		return
	}
	if !validOnBehalfOf(req.OnBehalfOf) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "on_behalf_of must be empty or a type-prefixed value")
		return
	}
	if req.Caller != nil && req.Caller.Validate() != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "caller must be harness, origin (interactive or automation) and session_ref as short tokens")
		return
	}
	if err := req.Trace.validate(); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := req.SpawnedBy.validate(req.Caller, req.Trace); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	sessionID := session.FromRequest(r)
	d, auditTrustedAgent, unmatched, err := l.decideAuthorize(r.Context(), sessionID, req)
	if err != nil {
		// The decision could not be made: ship the bounded check-error record
		// (error.category authorization_runtime) when diagnostics are on.
		l.recordFirstPartyPolicyCheckError(req)
		writeRuntimeError(w, http.StatusServiceUnavailable, "request_canceled", "request canceled")
		return
	}
	l.recordFirstPartyPolicyDecision(req, d, unmatched)
	resp := socketAuthorizeResponseForDecision(d, includeEnrollment)
	if unmatched {
		resp.Decision = "unmatched"
	}
	if l.emit != nil {
		auditReq := req
		if auditTrustedAgent {
			// The request's AgentID is untrusted. Record the session-bound
			// identity used for the policy decision.
			auditReq.AgentID = l.trustedAgentIDForSession(sessionID)
		}
		data := l.decisionEventJSONWithUnmatched(auditReq, sessionID, d, "", unmatched)
		l.emit(data)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// handleCredentialRelease serves POST /v1/credentials:release (see
// kei-connector-contracts docs/credential-passthrough.md). It re-runs the
// /v1/authorize decision for the request and, only on allow, releases the
// session-held connector credential (value + expiry). On a policy deny, or on
// an allow whose credential is missing/expired, it returns a typed reason_code
// and no credential — never a fallback. The audit records the decision and
// whether a credential was released, never the credential value.
func (l *LocalPDP) handleCredentialRelease(w http.ResponseWriter, r *http.Request) {
	var req socketAuthorizeRequest
	if err := decodeSocketJSONLimit(w, r, &req, maxSocketPlanRequest); err != nil || req.Schema != credentialReleaseRequestSchema {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "request must be a "+credentialReleaseRequestSchema+" object with no unknown fields")
		return
	}
	if err := req.Trace.validate(); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if err := req.SpawnedBy.validate(req.Caller, req.Trace); err != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	derived := false
	if req.Connector == nil {
		// A registered connector_binding tool names its own connector: derive
		// it (and the capability) from the verified bundle, never the caller.
		req.Connector, derived = l.deriveReleaseConnector(req)
	}
	if req.Connector == nil || req.Connector.ConnectorID == "" || (req.Connector.Capability == "" && !derived) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "a connector{connector_id, capability} is required unless tool names a registered connector_binding tool with tool_args")
		return
	}
	if (len(req.ToolContext) > 0 && len(req.ToolArgs) == 0) || (len(req.ToolArgs) > 0 && !l.isV2ConnectorTool(req.Tool)) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "tool_args and tool_context are only valid for a registered connector_binding tool")
		return
	}
	if req.Resource == "" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "a resource is required")
		return
	}
	if req.Caller != nil && req.Caller.Validate() != nil {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "caller must be harness, origin (interactive or automation) and session_ref as short tokens")
		return
	}
	if !validOnBehalfOf(req.OnBehalfOf) {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "on_behalf_of must be empty or a type-prefixed value")
		return
	}
	sessionID := session.FromRequest(r)
	if sub, ok := l.Sessions.Get(sessionID); ok && sub.SubjectKind == "service_principal" && req.Tool == "" {
		writeRuntimeError(w, http.StatusBadRequest, "invalid_request", "principal credential release requires a tool-bound shared credential request")
		return
	}
	var d pdp.Decision
	var auditTrustedAgent bool
	var err error
	if req.Tool != "" {
		d, auditTrustedAgent = l.decideCredentialReleaseV2(r.Context(), sessionID, req)
	} else {
		d, auditTrustedAgent, _, err = l.decideAuthorize(r.Context(), sessionID, req)
	}
	if err != nil {
		writeRuntimeError(w, http.StatusServiceUnavailable, "request_canceled", "request canceled")
		return
	}
	resp := socketCredentialReleaseResponse{Schema: credentialReleaseResponseSchema, Decision: "deny", ReasonCode: string(d.ReasonCode), Reason: d.Reason, BundleState: d.BundleState}
	if d.Allow {
		subject := ""
		if sub, ok := l.Sessions.Get(sessionID); ok {
			subject = sub.UserID
		}
		// A tool-bound release's resource is the policy target; the
		// credential is fetched for the connector's own audience instead.
		credentialResource := req.Resource
		if req.Tool != "" {
			credentialResource = l.connectorCredentialResource(req.Connector.ConnectorID)
		}
		descriptor, hasDescriptor := l.bundleConnector(req.Connector.ConnectorID)
		var expectedAccountModel string
		if req.Tool != "" && hasDescriptor {
			expectedAccountModel = descriptor.AccountModel
		}
		var cred *socketCredentialReleaseCred
		var releaseErr error
		if hasDescriptor && contract.CredentialSource(descriptor.CredentialSource) == contract.CredentialSourceOpaqueRef {
			// A tenant-stored credential: read from the runtime's
			// secret store, never from the identity service.
			cred, releaseErr = l.releaseTenantSecret(r.Context(), req.Tool != "", descriptor, credentialResource)
		} else if req.Tool != "" && hasDescriptor && descriptor.MCP == nil && invoke.IsSessionConnector(&descriptor) {
			// The identity service stores a user's own connection to a built-in
			// provider under the provider's name, not the connector's ID.
			releaseErr = l.useProviderCredential(r.Context(), sessionID, subject, descriptor.Provider, func(c credrelease.ProviderCredential) error {
				cred = &socketCredentialReleaseCred{
					ConnectorID: descriptor.ID, AccountModel: descriptor.AccountModel,
					AccessToken: c.AccessToken, ExpiresAt: c.ExpiresAt,
				}
				return nil
			})
		} else {
			releaseErr = l.UseConnectorCredential(r.Context(), sessionID, subject, req.Connector.ConnectorID, credentialResource, func(c credrelease.ConnectorCredential) error {
				if req.Tool != "" && (c.ConnectorID != req.Connector.ConnectorID || c.Resource != credentialResource) {
					return errCredentialAudienceMismatch
				}
				if req.Tool != "" && (expectedAccountModel == "" || c.AccountModel != expectedAccountModel || (c.AccountModel != "shared" && c.AccountModel != "per_user")) {
					return errCredentialAccountModelUnsupported
				}
				cred = &socketCredentialReleaseCred{
					ConnectorID: c.ConnectorID, Issuer: c.Issuer, Resource: c.Resource,
					AccountModel: c.AccountModel, AccessToken: c.AccessToken, ExpiresAt: c.ExpiresAt,
				}
				return nil
			})
		}
		harness := ""
		if req.Caller != nil && req.Caller.Harness != nil {
			harness = *req.Caller.Harness
		}
		l.ReportCredentialResult(subject, req.Connector.ConnectorID, harness, releaseErr)
		if releaseErr != nil {
			var denied *credrelease.DeniedError
			var secretErr *invoke.SecretError
			if errors.As(releaseErr, &secretErr) {
				resp.ReasonCode = secretErr.Code
			} else if errors.As(releaseErr, &denied) {
				resp.ReasonCode = credentialReleaseReason(denied.Reason)
			} else if errors.Is(releaseErr, errCredentialAccountModelUnsupported) {
				resp.ReasonCode = "account_model_not_supported"
			} else if errors.Is(releaseErr, errCredentialAudienceMismatch) {
				resp.ReasonCode = "credential_audience_mismatch"
			} else {
				resp.ReasonCode = "credential_provider_unavailable"
			}
			resp.Reason = "the session credential could not be released"
			if errors.As(releaseErr, &denied) {
				if reason := credrelease.ReconnectMessageForAccount(denied.Reason, denied.ReconnectHint, req.Connector.ConnectorID, descriptor.AccountModel); reason != "" {
					resp.Reason = reason
				} else if resp.ReasonCode == "credential_release_failed" {
					if reason := safeCredentialReleaseReason(denied.Reason); reason != "" {
						resp.Reason += ": " + reason
					}
				} else if denied.Reason == credrelease.ReasonNoSession {
					if sub, ok := l.Sessions.Get(sessionID); ok && sub.Source == "installation_owner" && sub.Token == "" {
						resp.Reason = "the owner has no linked identity or owner connections are off; link the owner identity or enable owner connections with kei bot connections enable"
					}
				}
			}
		} else {
			resp.Decision = "allow"
			resp.Credential = cred
		}
	}
	if d.PolicyID != "" {
		resp.PolicyID = d.PolicyID
	}
	if d.BundleVersion > 0 {
		resp.PolicyBundleVersion, resp.PolicyBundleDigest, resp.PolicyRevision = &d.BundleVersion, d.BundleDigest, &d.PolicyRevision
	}
	if l.emit != nil {
		auditReq := req
		if auditTrustedAgent {
			auditReq.AgentID = l.trustedAgentIDForSession(sessionID)
		}
		// The record is the decision the caller got: a policy allow whose
		// release failed is the deny with the release reason. credential_kind
		// is set only when a credential was handed out.
		auditDecision, kind := d, ""
		if resp.Decision == "allow" && resp.Credential != nil {
			kind = l.connectorCredentialKind(req.Connector.ConnectorID)
		} else if d.Allow {
			auditDecision.Allow = false
			auditDecision.ReasonCode = pdp.ReasonCode(resp.ReasonCode)
			auditDecision.Reason = resp.Reason
			auditDecision.DenySource = "runtime_state"
		}
		data := l.decisionEventJSON(auditReq, sessionID, auditDecision, kind)
		l.emit(data)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(resp)
}

// bundleConnector is connectorID's descriptor in the verified bundle.
func (l *LocalPDP) bundleConnector(connectorID string) (policybundle.Connector, bool) {
	e := l.evaluator.Load()
	if e == nil {
		return policybundle.Connector{}, false
	}
	verified, ok := e.Bundle()
	if !ok {
		return policybundle.Connector{}, false
	}
	return verified.Connector(connectorID)
}

// releaseTenantSecret reads an opaque_ref connector's credential from the
// tenant secret store, after the release decision allowed
// the call. Only a tool-bound request for a shared connector is released: a
// tenant-stored secret is one account for every caller, so a per_user (or any
// other) account model denies account_model_not_supported (owner decision
// 2026-11-15: secret_ref connectors are shared only). The value is returned
// only in the release response; it and its reference are never logged,
// audited or part of an error.
func (l *LocalPDP) releaseTenantSecret(ctx context.Context, toolBound bool, c policybundle.Connector, resource string) (*socketCredentialReleaseCred, error) {
	if !toolBound {
		return nil, &invoke.SecretError{Code: "credential_source_not_supported", Reason: "a tenant-stored credential is released only for a tool-bound request"}
	}
	if contract.AccountModel(c.AccountModel) != contract.AccountModelShared {
		return nil, &invoke.SecretError{Code: "account_model_not_supported", Reason: "a tenant-stored credential is released only for a shared connector"}
	}
	// Served from daemon memory: this never reads the store.
	secrets := l.ConnectorSecrets()
	if secrets == nil {
		return nil, &invoke.SecretError{Code: "credential_unavailable", Reason: "the connector credential is not available"}
	}
	value, err := secrets.Resolve(ctx, c)
	if err != nil {
		var secretErr *invoke.SecretError
		if errors.As(err, &secretErr) {
			return nil, err
		}
		return nil, &invoke.SecretError{Code: "credential_unavailable", Reason: "the connector credential is not available"}
	}
	// A tenant-stored secret has no issuer and no expiry: the harness asks
	// for it again on every call.
	return &socketCredentialReleaseCred{ConnectorID: c.ID, Resource: resource, AccountModel: c.AccountModel, AccessToken: value}, nil
}

// connectorCredentialResource is the audience the identity service issued
// connectorID's credential for: the canonical URI of its MCP server, or ""
// for a connector whose connection has none (a built-in OAuth provider such
// as linear). It is never the policy resource a tool call targets.
func (l *LocalPDP) connectorCredentialResource(connectorID string) string {
	e := l.evaluator.Load()
	if e == nil {
		return ""
	}
	verified, ok := e.Bundle()
	if !ok {
		return ""
	}
	connector, ok := verified.Connector(connectorID)
	if !ok || connector.MCP == nil || connector.MCP.URL == "" {
		return ""
	}
	resource, err := canonical.Resource(connector.MCP.URL)
	if err != nil {
		// Never "": that would match a connection recorded without one.
		return connector.MCP.URL
	}
	return resource
}

// credentialReleaseReason maps an internal credrelease deny reason to the
// contract's typed reason_code. Unknown reasons remain distinct from a
// disconnected credential.
func credentialReleaseReason(reason string) string {
	switch reason {
	case credrelease.ReasonNotConnected:
		return "credential_not_connected"
	case credrelease.ReasonReconnectRequired:
		return "credential_reconnect_required"
	case credrelease.ReasonMaxLifetimeExceeded:
		return "credential_max_lifetime_exceeded"
	case credrelease.ReasonAudienceMismatch:
		return "credential_audience_mismatch"
	case credrelease.ReasonProviderUnavailable:
		return "credential_provider_unavailable"
	case credrelease.ReasonProviderUnauthorized:
		return "credential_provider_unauthorized"
	case credrelease.ReasonNoSession:
		return "no_session"
	default:
		return "credential_release_failed"
	}
}

// Only structured reason identifiers may enter the response and audit. I11
// responses are untrusted and may otherwise contain secrets or body text.
func safeCredentialReleaseReason(reason string) string {
	if len(reason) == 0 || len(reason) > 64 {
		return ""
	}
	for _, c := range reason {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return ""
		}
	}
	return reason
}

func authorizeSyntaxCode(d pdp.Decision) string {
	if d.ReasonCode != pdp.ReasonUnsupportedShellSyntax || denyhint.ShellSyntaxHint(d.SyntaxCode) == "" {
		return ""
	}
	return d.SyntaxCode
}

func authorizeHint(d pdp.Decision) string {
	if d.ReasonCode == pdp.ReasonUnsupportedShellSyntax {
		return denyhint.ShellSyntaxHint(authorizeSyntaxCode(d))
	}
	return denyhint.Hint(string(d.ReasonCode))
}

func socketAuthorizeResponseForDecision(d pdp.Decision, includeEnrollment bool) socketAuthorizeResponse {
	resp := socketAuthorizeResponse{
		Schema: authorizeResponseSchema, Decision: "deny", ReasonCode: string(d.ReasonCode),
		SyntaxCode: authorizeSyntaxCode(d), Hint: authorizeHint(d), DenySource: d.DenySource,
		Reason: d.Reason, PolicyID: d.PolicyID,
		BundleState: d.BundleState,
	}
	if d.Allow {
		resp.Decision = policybundle.DecisionPermit
	}
	if includeEnrollment {
		resp.Enrollment = d.Enrollment
	}
	if d.BundleVersion > 0 {
		resp.PolicyBundleVersion, resp.PolicyBundleDigest, resp.PolicyRevision = &d.BundleVersion, d.BundleDigest, &d.PolicyRevision
	}
	return resp
}

func validOnBehalfOf(value string) bool {
	if value == "" {
		return true
	}
	kind, identifier, ok := strings.Cut(value, ":")
	return ok && strings.TrimSpace(kind) == kind && kind != "" && strings.TrimSpace(identifier) == identifier && identifier != ""
}

func typedSubject(subject pdp.Subject) string {
	kind := subject.SubjectKind
	if kind == "" {
		kind = "user"
	}
	if subject.UserID == "" {
		return ""
	}
	return kind + ":" + subject.UserID
}

func (l *LocalPDP) decisionEventJSON(req socketAuthorizeRequest, sessionID string, d pdp.Decision, credentialKind string) json.RawMessage {
	return l.decisionEventJSONWithUnmatched(req, sessionID, d, credentialKind, false)
}

// sessionGone reports whether a request was refused only because its session is
// gone. The caller opens a new session and sends the same call, span ID
// included, again. That gets a decision of its own, so the refusal is recorded
// under a new span ID and the caller's stays with the call.
func sessionGone(code pdp.ReasonCode) bool {
	return code == pdp.ReasonSessionNotFound || code == pdp.ReasonSessionRevalidationRequired
}

func (l *LocalPDP) decisionEventJSONWithUnmatched(req socketAuthorizeRequest, sessionID string, d pdp.Decision, credentialKind string, unmatched bool) json.RawMessage {
	spanID := req.SpanID
	if spanID == "" || sessionGone(d.ReasonCode) {
		spanID = uuid.NewString()
	}
	toolName := req.Tool
	var connectorID, connectorCapability *string
	if req.Connector != nil {
		connectorID = &req.Connector.ConnectorID
		connectorCapability = &req.Connector.Capability
		if toolName == "" {
			// A request that never named a harness tool keeps the connector
			// form in tool_name: connector calls stay queryable as a class and
			// tool_name stays non-empty.
			toolName = "connector:" + req.Connector.ConnectorID + "/" + req.Connector.Capability
		}
	}
	e := socketDecisionEvent{
		SpanID: spanID, InvokedAt: time.Now().UTC().Format(time.RFC3339Nano), DelegationDepth: req.DelegationDepth,
		AgentID: l.trustedAgentIDForSession(sessionID), Framework: req.Framework, ToolName: toolName, ResourcesTouched: []string{},
		ConnectorID: connectorID, ConnectorCapability: connectorCapability,
		Decision: "deny", BundleState: d.BundleState, DenySource: d.DenySource, ReasonCode: string(d.ReasonCode),
		SyntaxCode: authorizeSyntaxCode(d), CredentialKind: credentialKind,
	}
	if unmatched && (d.ReasonCode == "no_matching_policy" || d.Unparsed) {
		e.Decision = "unmatched"
	} else if d.Allow {
		e.Decision = "allow"
	}
	if d.AuditSubject != "" {
		e.InvokingSubject, e.SubjectSource = d.AuditSubject, d.AuditSubjectSource
	} else if subject, ok := l.Sessions.Get(sessionID); ok {
		e.InvokingSubject, e.SubjectSource = typedSubject(subject), pdp.SubjectSourceFor(subject)
	}
	// A deny without a resolved subject (no session, unlinked session) must
	// still carry a non-empty invoking_subject: the catalog's audit:flush
	// rejects empty values.
	e.InvokingSubject = SubjectOrDefault(e.InvokingSubject)
	if e.InvokingSubject == UnauthenticatedSubject {
		e.SubjectSource = pdp.SubjectSourceUnauthenticated
	}
	if req.OnBehalfOf != "" {
		e.OnBehalfOf = req.OnBehalfOf
	}
	e.SessionID = &sessionID
	if req.Resource != "" {
		e.ResourcesTouched = []string{req.Resource}
	}
	if req.ParentSpan != "" {
		e.ParentSpan = &req.ParentSpan
	}
	if req.ToolArgsDigest != "" {
		e.ToolArgsDigest = &req.ToolArgsDigest
	}
	e.ArgsCiphertext, e.RecipientKeyIDs = l.encryptShellCommand(req.ShellCommand)
	if c := req.Caller; c != nil {
		e.CallerHarness, e.CallerOrigin, e.CallerSessionRef = c.Harness, c.Origin, c.SessionRef
	}
	e.Trace = req.Trace
	if req.SpawnedBy != nil {
		e.SpawnedBy = req.SpawnedBy
	}
	if d.PolicyID != "" {
		e.PolicyID = &d.PolicyID
	}
	if d.Reason != "" {
		e.PolicyReason = &d.Reason
	}
	if d.BundleVersion > 0 {
		e.PolicyBundleVersion, e.PolicyBundleDigest, e.PolicyRevision = &d.BundleVersion, d.BundleDigest, &d.PolicyRevision
	}
	if id := l.identity.Load(); id != nil {
		e.OrgID, e.WorkspaceID = &id.OrgID, id.WorkspaceID
	}
	data, _ := json.Marshal(e)
	return data
}

func decodeSocketJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	return decodeSocketJSONLimit(w, r, dst, maxSocketRequest)
}

func decodeSocketJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data")
	}
	return nil
}

func writeRuntimeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]string{"message": message, "type": "runtime_error", "code": code},
	})
}
