// Package runtime contains customer-runtime control-plane operations.
package runtime

import (
	"context"
	"errors"
	"time"
)

// ErrInstallationRevoked is returned when the runtime installation has been
// revoked or is inactive. Callers should clear local policy state.
var ErrInstallationRevoked = errors.New("runtime installation is revoked or inactive")

// CollectorConfig is the subset of the root Config that the collector
// flush-client factories need, abstracted so runtime/ never imports the root
// package.
type CollectorConfig interface {
	IsRuntime() bool
	Token() string
	ControlPlaneURL() string
}

// PolicyConfig is the subset of the root Config that the runtime policy
// package needs, abstracted so runtime/ never imports the root package.
type PolicyConfig interface {
	PolicyStateDir() string
	Token() string
	// TokenSource is KEI_RUNTIME_TOKEN_SOURCE.
	TokenSource() string
	ControlPlaneURL() string
	IsProduction() bool
	Validate() error
	IsRuntime() bool
	PolicyAuditPath() string
	PolicyAuditMaxBytes() int64
}

// Identity is the subset of RuntimeIdentity needed for policy operations.
type Identity struct {
	ID          string
	OrgID       string
	WorkspaceID *string
	// AgentID is the default agent assigned to this installation by whoami.
	// It is trusted daemon identity, not caller-supplied request data.
	AgentID string
	// AgentIDs are all agents assigned to this installation by whoami. Explicit
	// session selectors must match this trusted assignment set.
	AgentIDs []string
	// FirstPartyDiagnosticsEnabled is the cached control-plane eligibility
	// snapshot. A zero fetched-at time means no trusted snapshot is available.
	FirstPartyDiagnosticsEnabled bool
	DiagnosticsPolicyFetchedAt   time.Time
	// ContractFeatures are the catalog contract features whoami advertised.
	ContractFeatures []string
}

// IsAgentAssigned reports whether agentID is the default or one of the
// additional agents assigned to this runtime installation.
func (i *Identity) IsAgentAssigned(agentID string) bool {
	if i == nil || agentID == "" {
		return false
	}
	if i.AgentID == agentID {
		return true
	}
	for _, assigned := range i.AgentIDs {
		if assigned == agentID {
			return true
		}
	}
	return false
}

// IdentityFunc is a function that resolves the runtime identity.
type IdentityFunc func() (*Identity, error)

// RuntimeConfig is the subset of the root Config that identity-link CLI
// handlers need, abstracted so runtime/ never imports the root package.
type RuntimeConfig interface {
	IsRuntime() bool
	Validate() error
	Token() string
	ControlPlaneURL() string
}

// RuntimeClientFactory creates a RuntimeClient from a base URL and timeout.
type RuntimeClientFactory func(baseURL string, timeout time.Duration) RuntimeClient

// SyncBundleFunc is a function that fetches and persists the policy bundle
// for the given identity. The caller supplies the closure from the root
// package where syncPolicyBundle and Config live.
type SyncBundleFunc func(identity *Identity) error

// CredentialConfig is the subset of the root Config that the credential sync
// command needs, abstracted so runtime/ never imports the root package.
type CredentialConfig interface {
	IsRuntime() bool
	ControlPlaneURL() string
	Token() string
	SyncKeyID() string
	SyncPrivateKey() string
	SyncPrivateKeyFile() string
}

// HeartbeatClient is the subset of the root RuntimeClient that the heartbeat
// loop needs, abstracted so runtime/ never imports the root package.
type HeartbeatClient interface {
	Heartbeat(ctx context.Context, token string, report HeartbeatReport) (*HeartbeatResponse, error)
}

// HeartbeatAgent is one whoami agent assignment on the identity event.
type HeartbeatAgent struct {
	AgentID   string `json:"agent_id"`
	IsDefault bool   `json:"is_default"`
}

// HeartbeatIdentity is the subset of RuntimeIdentity that the heartbeat
// emitter serialises for the identity stdout event.
type HeartbeatIdentity struct {
	ID            string
	OrgID         string
	WorkspaceID   *string
	Platform      string
	Status        string
	BindingStatus string
	AgentID       string
	Agents        []HeartbeatAgent
}
