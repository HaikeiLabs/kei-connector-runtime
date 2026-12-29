// Package pdp is kei-proxy's Go contract / in-process policy evaluator
// (the data-plane boundary): it decides governed calls from the persisted policy
// bundle and the in-memory session subject, with no network call per decision.
// The bundle schema validator is registered by the kei-connector-runtime root
// package; without it every bundle fails validation and every call is denied.
package pdp

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// Audience is the runtime installation the bundle must be issued to. It comes
// from WhoAmI at startup and is refreshed when a persisted bundle shows that
// the same installation moved to another workspace.
type Audience struct {
	InstallationID string
	OrgID          string
	WorkspaceID    string
}

// ConnectorTarget selects the connector path: the registered tool is found by
// connector and capability, and the agent must be bound to the capability.
type ConnectorTarget struct {
	ConnectorID string
	Capability  string
}

// Request is one governed call. It has no subject field: the acting subject
// comes only from the in-memory session that Session names.
type Request struct {
	// Session is the id of the session the call runs in (Sessions.Create);
	// empty or non-live ids deny with session_not_found.
	Session  string
	Tool     string // registry name in the bundle's policy_set.tools
	Action   string // optional; must equal the registered action
	Resource string
	AgentID  string // optional; the bundle's default agent when empty
	// BindingVersion is the connector binding version the caller pinned the
	// plan to, when it names one; the bundle evaluator denies a plan whose
	// pinned version is not the bundle's (binding_stale). Optional.
	BindingVersion string
	Connector      *ConnectorTarget
}

// Decision is the local outcome. Every runtime failure is a deny with a
// reason code; there is no default permit.
type Decision struct {
	Allow          bool
	Reason         string
	ReasonCode     ReasonCode
	SyntaxCode     string // bounded shellpolicy diagnostic; never contains command text
	ShellStage     int    // 1-based stage of a shell line that decided a deny or unmatched; 0 otherwise
	Unparsed       bool   // shell line Kei cannot parse and no deny target appears in: unmatched
	DenySource     string // runtime_state | registry | identity | policy
	PolicyID       string
	BundleVersion  int64
	BundleDigest   string
	PolicyRevision int64
	BundleState    string
	Enrollment     json.RawMessage // only with subject_unlinked
	AuditSubject   string          `json:"-"` // subject snapshot used by the decision; audit only
	// AuditSubjectSource is how AuditSubject was bound (SubjectSourceFor),
	// snapshotted with it; audit only.
	AuditSubjectSource string `json:"-"`
}

// Evaluator decides calls against the bundle persisted in a state directory.
type Evaluator struct {
	store       *policybundle.Store
	aud         Audience
	sessions    *Sessions
	now         func() time.Time
	memberships func(*policybundle.Verified, time.Time) policybundle.Memberships
}

// New opens the policy state directory. sessions may be nil, in which case
// there is never a session subject and human-source policies deny.
func New(stateDir string, aud Audience, sessions *Sessions) (*Evaluator, error) {
	if aud.InstallationID == "" || aud.OrgID == "" || aud.WorkspaceID == "" {
		return nil, errors.New("pdp: audience requires installation, org and workspace ids")
	}
	store, err := policybundle.OpenStore(stateDir)
	if err != nil {
		return nil, err
	}
	return &Evaluator{store: store, aud: aud, sessions: sessions, now: time.Now, memberships: policybundle.BundleMembershipsAt}, nil
}

// Evaluate decides one call. The error is non-nil only when ctx is done.
func (e *Evaluator) Evaluate(ctx context.Context, req Request) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	current, ok, reason := e.sessionSnapshot(req.Session)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	return e.evaluate(v, state, req, current), nil
}

func (e *Evaluator) sessionSnapshot(id string) (Subject, bool, ReasonCode) {
	if id == DefaultSession || e.sessions == nil {
		return Subject{}, false, ReasonSessionNotFound
	}
	return e.sessions.getWithReason(id)
}

func sessionPolicySubject(current Subject) *policybundle.SessionSubject {
	return &policybundle.SessionSubject{
		UserID: current.UserID, Email: current.Email, Source: current.Source,
		ExternalID: current.ExternalID, Status: string(current.Status),
	}
}

func decisionWithSubject(d Decision, current Subject) Decision {
	if current.UserID == "" {
		return d
	}
	kind := current.SubjectKind
	if kind == "" {
		kind = "user"
	}
	d.AuditSubject = kind + ":" + current.UserID
	d.AuditSubjectSource = SubjectSourceFor(current)
	return d
}

// Audit subject sources (the catalog's audit_records.subject_source,
// migration 217): how a decision's subject was bound to its session.
const (
	SubjectSourceCLI               = "cli"
	SubjectSourceLinkedIdentity    = "linked_identity"
	SubjectSourceInstallationOwner = "installation_owner"
	SubjectSourceServicePrincipal  = "service_principal"
	SubjectSourceUnauthenticated   = "unauthenticated"
)

// SubjectSourceFor names how sub was bound: a service principal token, the
// pinned installation-owner session (owner attribution, not a verified
// invoker), a verified `kei login` token, or a linked (source, external_id)
// identity from the signed bundle. It returns "" when sub carries no user,
// so the record's source stays unknown rather than guessed.
func SubjectSourceFor(sub Subject) string {
	switch {
	case sub.UserID == "":
		return ""
	case sub.SubjectKind == "service_principal":
		return SubjectSourceServicePrincipal
	case sub.Source == "installation_owner":
		return SubjectSourceInstallationOwner
	case sub.Source == "cli":
		return SubjectSourceCLI
	case sub.Source != "" && sub.Status == StatusLinked:
		return SubjectSourceLinkedIdentity
	}
	return ""
}

func v2Decision(d policybundle.Decision, v *policybundle.Verified, state policybundle.State, current Subject) Decision {
	return decisionWithSubject(Decision{
		Allow:          d.Outcome == "allow",
		Reason:         d.Reason,
		ReasonCode:     ReasonCode(d.ReasonCode),
		DenySource:     denySource(ReasonCode(d.ReasonCode)),
		PolicyID:       d.PolicyID,
		BundleVersion:  v.Payload.BundleVersion,
		BundleDigest:   v.Digest,
		PolicyRevision: v.Payload.PolicyRevision,
		BundleState:    string(state),
	}, current)
}

func sessionDenial(reasonCode ...ReasonCode) Decision {
	code := ReasonSessionNotFound
	if len(reasonCode) > 0 && reasonCode[0] != "" {
		code = reasonCode[0]
	}
	reason := "the session does not exist or has ended"
	if code == ReasonSessionRevalidationRequired {
		reason = "the session has exceeded its max age and must be revalidated"
	}
	return Decision{Reason: reason, ReasonCode: code, DenySource: "identity"}
}

// Connector is a connector entry from the policy bundle.
type Connector = policybundle.Connector

// ConnectorGrant is a connector call's decision together with what the daemon
// needs to run it, all from the same bundle and session snapshot.
type ConnectorGrant struct {
	Decision
	// Connector is the bundle's entry for the requested connector, if any.
	Connector *Connector
	// Descriptors is true when the bundle carries connector descriptors
	// (the descriptor section): Connector is then the connector's descriptor, and a missing
	// entry is a broken bundle rather than an older catalog.
	Descriptors bool
	// Subject is the session subject the decision was made for (no token);
	// HasSession is false when there was no session.
	Subject    Subject
	HasSession bool
}

// EvaluateConnector decides a connector call (req.Connector is required) and
// returns the bundle connector and session subject it was decided with. The
// error is non-nil only when ctx is done.
func (e *Evaluator) EvaluateConnector(ctx context.Context, req Request) (ConnectorGrant, error) {
	if err := ctx.Err(); err != nil {
		return ConnectorGrant{}, err
	}
	if req.Connector == nil {
		return ConnectorGrant{Decision: Decision{Reason: "connector target is required", ReasonCode: ReasonToolNotRegistered, DenySource: "registry"}}, nil
	}
	current, ok, reason := e.sessionSnapshot(req.Session)
	if !ok {
		return ConnectorGrant{Decision: sessionDenial(reason)}, nil
	}
	v, state, err := e.check()
	if err != nil {
		return ConnectorGrant{Decision: decisionWithSubject(stateDenial(state), current)}, nil
	}
	d := e.evaluate(v, state, req, current)
	g := ConnectorGrant{Decision: d, Subject: current, HasSession: true}
	g.Subject.Token, g.Subject.Enrollment = "", nil
	if c, ok := v.Connector(req.Connector.ConnectorID); ok {
		g.Connector = &c
	}
	g.Descriptors = v.CarriesConnectorDescriptors()
	return g, nil
}

// evaluate decides req against v using the subject snapshot already acquired
// for this request.
func (e *Evaluator) evaluate(v *policybundle.Verified, state policybundle.State, req Request, current Subject) Decision {
	call := policybundle.Call{Tool: req.Tool, Action: req.Action, Resource: req.Resource, AgentID: req.AgentID}
	if req.Connector != nil {
		call.ConnectorID, call.Capability, call.ConnectorInvocation = req.Connector.ConnectorID, req.Connector.Capability, true
	}
	subject := sessionPolicySubject(current)
	now := e.now().UTC()
	d := v.EvaluateSessionAt(call, subject, e.memberships(v, now), now)
	out := decisionWithSubject(Decision{
		Allow:          d.Outcome == "allow",
		Reason:         d.Reason,
		ReasonCode:     ReasonCode(d.ReasonCode),
		DenySource:     denySource(ReasonCode(d.ReasonCode)),
		PolicyID:       d.PolicyID,
		BundleVersion:  v.Payload.BundleVersion,
		BundleDigest:   v.Digest,
		PolicyRevision: v.Payload.PolicyRevision,
		BundleState:    string(state),
	}, current)
	if out.ReasonCode == "subject_unlinked" && len(current.Enrollment) > 0 {
		out.Enrollment = append(json.RawMessage(nil), current.Enrollment...)
	}
	return out
}

// HarnessCall is a pre-built harness tool call.
type HarnessCall = policybundle.HarnessCall

// HarnessResult is the kei.harness-match/v1 outcome: permit, deny, unmatched
// or not_renderable, the deciding policy, and a reason code for non-permit,
// non-deny outcomes (the harness-result extension).
type HarnessResult struct {
	Outcome  string
	PolicyID string
	Reason   string
}

// EvaluateHarness applies kei.harness-match/v1 to a harness tool call. A bundle
// that is missing, invalid or expired gives not_renderable, so nothing is
// rendered from it.
func (e *Evaluator) EvaluateHarness(ctx context.Context, call HarnessCall) (HarnessResult, error) {
	if err := ctx.Err(); err != nil {
		return HarnessResult{}, err
	}
	v, state, err := e.check()
	if err != nil {
		reason := policybundle.HarnessReasonBundleInvalid
		if state == policybundle.Cold || state == "" {
			// No bundle at all, not a decode error.
		}
		return HarnessResult{Outcome: policybundle.HarnessNotRenderable, Reason: reason}, nil
	}
	outcome, policyID, reason := v.EvaluateHarness(call)
	return HarnessResult{Outcome: outcome, PolicyID: policyID, Reason: reason}, nil
}

// AuthorizeV2HarnessTool evaluates a registered harness-executor tool for the
// subject held by a live named session. It never accepts a caller-supplied
// subject and does not execute the harness tool.
func (e *Evaluator) AuthorizeV2HarnessTool(ctx context.Context, req Request) (Decision, error) {
	return e.authorizeV2HarnessTool(ctx, req, "", "", "")
}

// AuthorizeV2HarnessToolForTarget evaluates a harness-executed tool against
// its exact connector release target in the same decision.
func (e *Evaluator) AuthorizeV2HarnessToolForTarget(ctx context.Context, req Request, connectorID, capability, resource string) (Decision, error) {
	return e.authorizeV2HarnessTool(ctx, req, connectorID, capability, resource)
}

// AuthorizeV2HarnessToolRelease decides a connector credential release for a
// harness-executed tool: the target decision, plus the rule that only a permit
// whose selector names connectorID releases. It reads only the
// in-memory bundle.
func (e *Evaluator) AuthorizeV2HarnessToolRelease(ctx context.Context, req Request, connectorID, capability, resource string) (Decision, error) {
	return e.authorizeV2HarnessToolWith(ctx, req, func(v *policybundle.Verified, subject *policybundle.SessionSubject, now time.Time) policybundle.Decision {
		return v.EvaluateV2HarnessToolRelease(req.Tool, req.AgentID, connectorID, capability, resource, subject, now)
	})
}

// AuthorizeV2ConnectorPlan authorizes the complete registered connector plan
// for the live named session. The plan definition is bundle-trusted; raw args
// and context are schema-validated and used only to derive policy targets.
func (e *Evaluator) AuthorizeV2ConnectorPlan(ctx context.Context, req Request, args, contextData []byte) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if req.Session == DefaultSession {
		return Decision{Reason: "v2 connector authorization requires a named session", ReasonCode: "session_required", DenySource: "identity"}, nil
	}
	current, ok, reason := e.sessionSnapshot(req.Session)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	subject := sessionPolicySubject(current)
	tool, ok := v.V2ConnectorTool(req.Tool, e.now().UTC())
	if !ok || tool.Route.ConnectorBinding == nil || tool.Route.ConnectorBinding.ConnectorID == "" {
		d := policybundle.Decision{Outcome: "deny", ReasonCode: "tool_not_registered", Reason: "connector tool is not registered for this connector"}
		return v2Decision(d, v, state, current), nil
	}
	connectorID := tool.Route.ConnectorBinding.ConnectorID
	operations, err := policybundle.BuildV2Operations(tool, connectorID, args, contextData)
	if err != nil {
		d := policybundle.Decision{Outcome: "deny", ReasonCode: "operation_plan_invalid", Reason: "tool arguments do not satisfy the registered operation plan"}
		return v2Decision(d, v, state, current), nil
	}
	if req.BindingVersion != "" {
		for i := range operations {
			operations[i].BindingVersion = req.BindingVersion
		}
	}
	d := v.EvaluateV2Plan(req.Tool, req.AgentID, subject, operations, e.now().UTC())
	return v2Decision(d, v, state, current), nil
}

// AuthorizeV2UnregisteredTool evaluates an unregistered tool name for the
// verified installation-owner subject held by a live named session.
func (e *Evaluator) AuthorizeV2UnregisteredTool(ctx context.Context, req Request) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if req.Session == DefaultSession {
		return Decision{Reason: "v2 unregistered-tool authorization requires a named session", ReasonCode: ReasonSessionRequired, DenySource: "identity"}, nil
	}
	current, ok, reason := e.sessionSnapshot(req.Session)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	d := v.EvaluateV2UnregisteredTool(req.Tool, req.AgentID, sessionPolicySubject(current), e.now().UTC())
	return v2Decision(d, v, state, current), nil
}

// AuthorizeV2MCP evaluates one canonical MCP slug/tool identity for a live
// named session. The verified bundle must contain the connector and explicitly
// approved tool; registry discovery alone never grants permission.
func (e *Evaluator) AuthorizeV2MCP(ctx context.Context, sessionID, slug, tool, agentID, harnessKind string) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if sessionID == DefaultSession {
		return Decision{Reason: "v2 MCP authorization requires a named session", ReasonCode: ReasonSessionRequired, DenySource: "identity"}, nil
	}
	current, ok, reason := e.sessionSnapshot(sessionID)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	if v.Payload.Schema != "kei.policy-bundle/v2" {
		return decisionWithSubject(Decision{Reason: "MCP authorization requires a verified v2 policy bundle", ReasonCode: ReasonToolNotRegistered, DenySource: "registry", BundleState: string(state)}, current), nil
	}
	connector, ok := v.MCPConnector(slug)
	if !ok || connector.MCP == nil || connector.MCP.ApprovedManifestHash == "" {
		return decisionWithSubject(Decision{Reason: "MCP connector has no approved manifest", ReasonCode: ReasonToolNotRegistered, DenySource: "registry", BundleVersion: v.Payload.BundleVersion, BundleDigest: v.Digest, PolicyRevision: v.Payload.PolicyRevision, BundleState: string(state)}, current), nil
	}
	approved := false
	for _, candidate := range connector.MCP.ApprovedTools {
		if candidate.Name == tool {
			approved = true
			break
		}
	}
	if !approved {
		return decisionWithSubject(Decision{Reason: "MCP tool is not in the approved manifest", ReasonCode: ReasonToolNotRegistered, DenySource: "registry", BundleVersion: v.Payload.BundleVersion, BundleDigest: v.Digest, PolicyRevision: v.Payload.PolicyRevision, BundleState: string(state)}, current), nil
	}
	d := v.EvaluateV2MCP(slug, tool, agentID, harnessKind, sessionPolicySubject(current), e.now().UTC())
	return v2Decision(d, v, state, current), nil
}

// IsV2UnregisteredTool reports whether name has no tool registration in the
// currently verified v2 bundle.
func (e *Evaluator) IsV2UnregisteredTool(name string) bool {
	v, ok := e.Bundle()
	return ok && v.Payload.Schema == "kei.policy-bundle/v2" && !v.V2ToolRegistered(name)
}

func (e *Evaluator) authorizeV2HarnessTool(ctx context.Context, req Request, connectorID, capability, resource string) (Decision, error) {
	return e.authorizeV2HarnessToolWith(ctx, req, func(v *policybundle.Verified, subject *policybundle.SessionSubject, now time.Time) policybundle.Decision {
		if connectorID == "" && isPiFilesystemTool(req.Tool) {
			if req.Resource == "" {
				return policybundle.Decision{Outcome: "deny", ReasonCode: "resource_required", Reason: "Pi filesystem authorization requires the canonical resource path"}
			}
			pathDecision := v.EvaluateV2HarnessPath(req.Resource, req.AgentID, subject, now)
			if pathDecision.Outcome == "deny" && pathDecision.ReasonCode != "no_matching_policy" {
				return pathDecision
			}
		}
		return v.EvaluateV2HarnessToolForTarget(req.Tool, req.AgentID, connectorID, capability, resource, subject, now)
	})
}

func isPiFilesystemTool(tool string) bool {
	switch tool {
	case "pi.read", "pi.write", "pi.edit":
		return true
	default:
		return false
	}
}

func (e *Evaluator) authorizeV2HarnessToolWith(ctx context.Context, req Request, evaluate func(*policybundle.Verified, *policybundle.SessionSubject, time.Time) policybundle.Decision) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	if req.Session == DefaultSession {
		return Decision{Reason: "v2 harness authorization requires a named session", ReasonCode: ReasonSessionRequired, DenySource: "identity"}, nil
	}
	current, ok, reason := e.sessionSnapshot(req.Session)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	d := evaluate(v, sessionPolicySubject(current), e.now().UTC())
	return v2Decision(d, v, state, current), nil
}

// AuthorizeV2Model decides a model call for the subject held by the request's
// session. The calling agent's model-profile assignment in the
// bundle is the permission; nothing is resolved online. An unusable bundle
// (missing, expired, revoked, stale) is a denial, because no path may permit a
// model call from it.
func (e *Evaluator) AuthorizeV2Model(ctx context.Context, sessionID, agentID, profileID string) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	current, ok, reason := e.sessionSnapshot(sessionID)
	if !ok {
		return sessionDenial(reason), nil
	}
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	m := v.EvaluateV2Model(profileID, agentID, sessionPolicySubject(current), e.now().UTC())
	return v2Decision(m, v, state, current), nil
}

// ReconcileSession is the compatibility wrapper for callers that ignore revoked ids.
func (e *Evaluator) ReconcileSession() { e.ReconcileSessions() }
func (e *Evaluator) ReconcileSessions() []string {
	if e.sessions == nil {
		return nil
	}
	v, _, err := e.check()
	if err != nil {
		if errors.Is(err, policybundle.ErrSubjectSnapshotStale) {
			return e.sessions.revokeIf(func(sub Subject) bool { return sub.Status == StatusLinked })
		}
		return nil
	}
	now := e.now().UTC()
	m := e.memberships(v, now)
	return e.sessions.revokeIf(func(sub Subject) bool {
		if sub.Status != StatusLinked {
			return false
		}
		// Principal bindings are checked against the current bundle and trusted
		// agent on authorization, not against human identity memberships.
		if sub.SubjectKind == "service_principal" {
			return false
		}
		if sub.Source == "installation_owner" {
			return v.Payload.Subject == nil || v.Payload.Subject.UserID != sub.UserID
		}
		// A cli login session belongs to the user kei login signed in, not to a
		// bundle identity, so it carries no external id and the external-id rule
		// below does not apply. It survives a refresh while that user is still a
		// linked member, and is ended on the refresh once the user is no longer
		// listed as linked (logout and token expiry end it elsewhere).
		if sub.Source == "cli" {
			_, linked := v.LookupLinkedUser(sub.UserID, now)
			return !linked
		}
		if v.Payload.SubjectResolution.Mode == "bundle" {
			id, found := v.LookupIdentity(sub.Source, sub.ExternalID, now)
			if sub.Source == "" || sub.ExternalID == "" || !found || id.UserID != sub.UserID || id.Status != policybundle.SubjectLinked {
				return true
			}
		}
		if m == nil {
			return v.Payload.SubjectResolution.Mode == "bundle"
		}
		_, _, granted, known := m.Lookup(sub.UserID)
		return (known && !granted) || (v.Payload.SubjectResolution.Mode == "bundle" && (!known || !granted))
	})
}

// RevokeSession revokes every session because the installation was revoked.
func (e *Evaluator) RevokeSession() {
	if e.sessions != nil {
		e.sessions.revoke()
	}
}

// ResolveBundleIdentity looks up one external identity in the current verified
// local bundle. It performs no control-plane request and rejects stale bundle
// state, non-bundle mode, duplicate matches, and expired identities.
func (e *Evaluator) ResolveBundleIdentity(source, externalID string) (policybundle.Identity, bool) {
	v, _, err := e.check()
	if err != nil {
		return policybundle.Identity{}, false
	}
	return v.LookupIdentity(source, externalID, e.now().UTC())
}

// LookupLinkedUser resolves one fresh linked identity by user ID. The identity
// may carry a subject token used only by the daemon's credential store.
func (e *Evaluator) LookupLinkedUser(userID string) (policybundle.Identity, bool) {
	v, _, err := e.check()
	if err != nil {
		return policybundle.Identity{}, false
	}
	return v.LookupLinkedUser(userID, e.now().UTC())
}

// BundleServicePrincipalIdentity resolves a principal only from the current
// verified bundle and only for the agent named by its binding projection.
func (e *Evaluator) BundleServicePrincipalIdentity(id, agentID string) (policybundle.ServicePrincipalIdentity, bool) {
	return e.lookupBundleServicePrincipalIdentity(func(candidate policybundle.ServicePrincipalIdentity) bool {
		return candidate.ServicePrincipalID == id
	}, agentID)
}

// BundleServicePrincipalIdentityByName resolves exactly one named principal
// from the current bundle for the trusted agent.
func (e *Evaluator) BundleServicePrincipalIdentityByName(name, agentID string) (policybundle.ServicePrincipalIdentity, bool) {
	return e.lookupBundleServicePrincipalIdentity(func(candidate policybundle.ServicePrincipalIdentity) bool {
		return candidate.ServicePrincipalName == name
	}, agentID)
}

func (e *Evaluator) lookupBundleServicePrincipalIdentity(matches func(policybundle.ServicePrincipalIdentity) bool, agentID string) (policybundle.ServicePrincipalIdentity, bool) {
	v, _, err := e.check()
	if err != nil || v.Payload.Schema != "kei.policy-bundle/v2" || !v.SubjectSnapshotFresh(e.now().UTC()) {
		return policybundle.ServicePrincipalIdentity{}, false
	}
	var found *policybundle.ServicePrincipalIdentity
	for i := range v.Payload.ServicePrincipalIdentities {
		candidate := &v.Payload.ServicePrincipalIdentities[i]
		if candidate.AgentID != agentID || candidate.SubjectType != "service_principal" || !matches(*candidate) {
			continue
		}
		if found != nil {
			return policybundle.ServicePrincipalIdentity{}, false
		}
		found = candidate
	}
	if found == nil || !e.now().UTC().Before(found.ExpireTime) {
		return policybundle.ServicePrincipalIdentity{}, false
	}
	out := *found
	out.Groups = append([]string(nil), found.Groups...)
	return out, true
}

// BundleIdentities returns the identities from the current verified bundle,
// or nil when the bundle is missing, invalid, expired, or has no identities.
func (e *Evaluator) BundleIdentities() []policybundle.Identity {
	v, _, err := e.check()
	if err != nil {
		return nil
	}
	return v.Payload.Identities
}

// BundleInstallationSubject returns the current verified v2 installation subject.
// The returned subject is copied so callers cannot mutate the verified payload.
func (e *Evaluator) BundleInstallationSubject() (*policybundle.InstallationSubject, bool) {
	v, _, err := e.check()
	if err != nil || v.Payload.Schema != "kei.policy-bundle/v2" || v.Payload.Subject == nil || v.Payload.Subject.UserID == "" {
		return nil, false
	}
	subject := *v.Payload.Subject
	subject.Groups = append([]string(nil), subject.Groups...)
	return &subject, true
}

// BundleStatus reports the locally stored bundle schema and state without
// contacting the control plane. Schema is retained for invalid/expired bundles
// when it can be safely read from the stored document.
func (e *Evaluator) BundleStatus() (policybundle.Status, error) {
	return e.store.Status(e.now().UTC())
}

// IsV2HarnessTool reports whether name has an explicit harness_executor route
// in the current verified v2 bundle. It performs no network request.
func (e *Evaluator) IsV2HarnessTool(name string) bool {
	route, isV2 := e.V2ToolRoute(name)
	return isV2 && route == "harness_executor"
}

// IsV2ConnectorTool reports whether name resolves to a registered connector_binding route.
func (e *Evaluator) IsV2ConnectorTool(name string) bool {
	route, isV2 := e.V2ToolRoute(name)
	return isV2 && route == "connector_binding"
}

// V2ToolRoute reports the route kind for name in the current verified v2
// bundle. The second result is false when no valid v2 bundle is active; an
// empty route with true means the name is not registered. It performs no
// network request.
func (e *Evaluator) V2ToolRoute(name string) (route string, isV2 bool) {
	v, _, err := e.check()
	if err != nil || v.Payload.Schema != "kei.policy-bundle/v2" {
		return "", false
	}
	now := e.now().UTC()
	if v.V2HarnessTool(name, now) {
		return "harness_executor", true
	}
	if _, ok := v.V2ConnectorTool(name, now); ok {
		return "connector_binding", true
	}
	return "", true
}

// InactiveBundleDenial reports whether the bundle in force is anything but
// active (cold, stale, expired, invalid, unsupported or revoked) and, if so,
// returns the same runtime_state denial a decision on it would carry. A
// refresh-stale bundle still decides calls; callers that hand bundle data out
// of the daemon use this to refuse it as well.
func (e *Evaluator) InactiveBundleDenial() (Decision, bool) {
	_, state, err := e.check()
	if err == nil && state == policybundle.Active {
		return Decision{}, false
	}
	if err == nil && state == "" {
		state = policybundle.Cold
	}
	return stateDenial(state), true
}

// Bundle returns the verified bundle in force, or false when none is valid.
func (e *Evaluator) Bundle() (*policybundle.Verified, bool) {
	v, _, err := e.check()
	return v, err == nil && v != nil
}

func (e *Evaluator) check() (*policybundle.Verified, policybundle.State, error) {
	return e.store.Check(e.aud.InstallationID, e.aud.OrgID, e.aud.WorkspaceID, e.now().UTC())
}

func stateDenial(state policybundle.State) Decision {
	code := ReasonPolicyBundleMissing
	switch state {
	case policybundle.Expired:
		code = "policy_bundle_expired"
	case policybundle.Stale:
		code = "subject_snapshot_stale"
	case policybundle.Invalid:
		code = ReasonPolicyBundleInvalid
	case policybundle.Unsupported:
		code = "policy_bundle_unsupported"
	case policybundle.Revoked:
		code = "installation_revoked"
	}
	if state == "" {
		state = policybundle.Cold
	}
	return Decision{Reason: "no valid local policy bundle", ReasonCode: code, DenySource: "runtime_state", BundleState: string(state)}
}

func denySource(code ReasonCode) string {
	switch {
	case code == "":
		return ""
	case strings.HasPrefix(string(code), "policy_bundle_"), code == "installation_revoked", code == "startup_config_invalid":
		return "runtime_state"
	case strings.HasPrefix(string(code), "tool_"), strings.HasPrefix(string(code), "agent_"), strings.HasPrefix(string(code), "model_"):
		return "registry"
	case strings.HasPrefix(string(code), "subject_"), code == ReasonSessionNotFound, code == ReasonSessionRequired:
		return "identity"
	}
	return "policy"
}
