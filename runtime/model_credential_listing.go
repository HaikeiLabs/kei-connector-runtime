package runtime

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
)

// Model credentials by reference: the runtime names a model profile's secret
// (secret_ref) and the harness reads the key with its own identity. For one
// minor release, GET /v1/model-config and `kei-proxy model profile` still
// return the key; each such read is marked deprecated, logged and audited.

const (
	// ModelCredentialListingDeprecation is the "deprecations" entry on a
	// listing response that still carries the model API key.
	ModelCredentialListingDeprecation = "model_credential_in_listing"
	// ReasonModelCredentialInListing is the reason_code of the audit record
	// for a deprecated model-key read from a listing.
	ReasonModelCredentialInListing = "model_credential_in_listing_deprecated"

	// ModelCredentialSurfaceSocket and ModelCredentialSurfaceCLI prefix the
	// audit record's tool_name, so the record names where the key was read.
	ModelCredentialSurfaceSocket = "model-config"
	ModelCredentialSurfaceCLI    = "model-profile"
)

// ModelCredentialListingRead is one deprecated model-key read for the audit
// trail. It holds no key and no secret reference.
type ModelCredentialListingRead struct {
	Surface     string
	ProfileID   string
	AgentID     string
	OrgID       string
	WorkspaceID string
	SessionID   string
	Subject     string
}

// ModelCredentialListingAuditEvent is the decision audit record for r: an
// allow on tool_name <surface>:<profile_id> with reason_code
// ReasonModelCredentialInListing. It carries no credential_kind: the
// catalog's audit:flush accepts that field only for a connector tool and
// would drop the record.
func ModelCredentialListingAuditEvent(r ModelCredentialListingRead) json.RawMessage {
	e := socketDecisionEvent{
		SpanID: uuid.NewString(), InvokedAt: time.Now().UTC().Format(time.RFC3339Nano),
		AgentID: r.AgentID, ToolName: r.Surface + ":" + r.ProfileID, InvokingSubject: SubjectOrDefault(r.Subject),
		ResourcesTouched: []string{"model:" + r.ProfileID}, Decision: "allow", ReasonCode: ReasonModelCredentialInListing,
	}
	if r.OrgID != "" {
		e.OrgID = &r.OrgID
	}
	if r.WorkspaceID != "" {
		e.WorkspaceID = &r.WorkspaceID
	}
	if r.SessionID != "" {
		e.SessionID = &r.SessionID
	}
	data, _ := json.Marshal(e)
	return data
}

// AuditModelCredentialListing records that GET /v1/model-config returned
// profileID's API key to the caller of r. agentID is the profile's agent; the
// runtime's own agent stands in when it is empty.
func (l *LocalPDP) AuditModelCredentialListing(r *http.Request, profileID, agentID string) {
	if l.emit == nil {
		return
	}
	read := ModelCredentialListingRead{Surface: ModelCredentialSurfaceSocket, ProfileID: profileID, AgentID: agentID, SessionID: session.FromRequest(r)}
	if read.AgentID == "" {
		read.AgentID = l.trustedAgentID()
	}
	if sub, ok := l.Sessions.Get(read.SessionID); ok {
		read.Subject = typedSubject(sub)
	}
	if id := l.identity.Load(); id != nil {
		read.OrgID = id.OrgID
		if id.WorkspaceID != nil {
			read.WorkspaceID = *id.WorkspaceID
		}
	}
	l.emit(ModelCredentialListingAuditEvent(read))
}
