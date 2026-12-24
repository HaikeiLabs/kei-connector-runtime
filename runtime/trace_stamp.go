package runtime

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"sync"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/google/uuid"
)

// TraceStamper stamps "trace" (a TraceRef) and "session_ref" on decision and
// harness_tool records as the collector ships them (ADR-054 §2, §4). The
// sessionid.Resolver of the process that owns the state directory (serve or
// runtime heartbeat) is the directory's single writer of trace_session_id;
// hooks and the socket only spool native IDs and the ks_ session.
//
// Nothing is stamped unless the catalog advertises trace_ref_v1, and the
// fields are then removed from every record, so an older catalog's strict
// flush handlers never see them. A nil *TraceStamper stamps nothing.
type TraceStamper struct {
	sessions *sessionid.Resolver
	features FeatureSource
	// installation reports this kei-proxy's installation ID, or "" while it
	// is not known yet. A spawned harness joins its parent only when the
	// parent's installation is this one; nil is the same as "".
	installation func() string
	// warnedInstallations remembers the spawned parents already logged, so
	// a rejected parent is logged once per parent installation (§6).
	warnMu              sync.Mutex
	warnedInstallations map[string]bool
}

// TraceStamperOption configures a TraceStamper at construction.
type TraceStamperOption func(*TraceStamper)

// WithInstallationSource sets how the stamper learns this kei-proxy's
// installation ID. Without it, or before the ID is known, a spawned record
// stamps as it did before spawned runs existed.
func WithInstallationSource(fn func() string) TraceStamperOption {
	return func(s *TraceStamper) { s.installation = fn }
}

// NewTraceStamper returns a stamper that resolves sessions with sessions and
// reads the catalog's contract features from features. A nil sessions
// resolver disables stamping.
func NewTraceStamper(sessions *sessionid.Resolver, features FeatureSource, opts ...TraceStamperOption) *TraceStamper {
	s := &TraceStamper{sessions: sessions, features: features}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// EnableTraceStamping makes c stamp trace on the records it ships. Only the
// process that claimed the state directory calls it: it owns the session map.
func (c *Collector) EnableTraceStamping(s *TraceStamper) { c.trace = s }

func (s *TraceStamper) active() bool {
	return s != nil && s.sessions != nil && s.features != nil && s.features.Has(FeatureTraceRefV1)
}

// subagentRun names the harness's own subagent a record comes from. The zero
// value is the session's root run.
type subagentRun struct {
	// NativeAgentID is the harness's subagent ID; it is the run key.
	NativeAgentID string
	AgentType     string
}

// stamp resolves req to its trace session and to the record's run: the root
// run, or for a subagent a child run whose parent is the root run (Claude
// Code subagents do not nest). ok is false when the request has no session
// key or the result breaks the wire rule.
func (s *TraceStamper) stamp(req sessionid.Request, linkage traceref.Linkage, sub subagentRun) (ref *traceref.TraceRef, sessionRef string, ok bool) {
	sess, err := s.sessions.Resolve(req)
	if err != nil {
		return nil, "", false
	}
	root, err := s.sessions.RunID(sess.TraceSessionID, sessionid.RootRun)
	if err != nil {
		return nil, "", false
	}
	r := traceref.TraceRef{TraceSessionID: sess.TraceSessionID, AgentRunID: root, Linkage: linkage}
	if sub.NativeAgentID != "" && sub.NativeAgentID != sessionid.RootRun {
		child, err := s.sessions.RunID(sess.TraceSessionID, sub.NativeAgentID)
		if err != nil {
			return nil, "", false
		}
		parent := root // a copy, so root runs do not pay for the pointer
		r.AgentRunID, r.ParentAgentRunID, r.Linkage = child, &parent, traceref.LinkageHook
		r.NativeAgentID, r.AgentType = sub.NativeAgentID, sub.AgentType
	}
	if !s.features.Has(FeatureSubagentFieldsV1) {
		r = r.WithoutSubagentFields()
	}
	if r.Validate() != nil {
		// Over-long native fields are display-only: drop them, keep the run.
		r = r.WithoutSubagentFields()
		if r.Validate() != nil {
			return nil, "", false
		}
	}
	if req.KSToken != "" {
		sessionRef = sessionid.KSRef(req.KSToken)
	}
	return &r, sessionRef, true
}

// stampBatch stamps b's decision and harness_tool records in spool order,
// or, when stamping is off, clears any trace fields so they are never sent.
// It stamps the outcome fields first, gated on outcome_v1 on its own
// (stampOutcomes).
func (s *TraceStamper) stampBatch(b *parsedBatch) {
	s.stampOutcomes(b)
	active := s.active()
	for _, ref := range b.order {
		if ref.harness {
			b.harnessTool[ref.i] = s.stampHarness(b.harnessTool[ref.i], active)
			continue
		}
		e := &b.decisions[ref.i]
		sdkRun := e.Trace // the SDK's run from the socket, without a trace session
		spawned := e.SpawnedBy
		e.Trace, e.SessionRef, e.SpawnedBy = nil, "", nil
		if !active {
			continue
		}
		// A harness the SDK launched (eng spec spawned-harness-subagent §7):
		// its decision joins its parent's trace session. A partial or
		// malformed set, a catalog without spawned_runs_v1, a parent from
		// another installation, or a record that names no caller stamps as it
		// did before spawned runs existed.
		if by, ok := spawnedParentOf(spawned); ok && s.spawnedActive() && s.ownInstallationAccepts(by.InstallationID) {
			if tr, sessionRef, ok := s.stampSpawnedDecision(e, by, b.decisionKS[ref.i]); ok {
				e.Trace, e.SessionRef = tr, sessionRef
				continue
			}
		}
		// A decision record comes from the socket: an SDK or custom session
		// known by its ks_ token, at the run the SDK reported or else at its
		// root run.
		if ks := b.decisionKS[ref.i]; ks != "" {
			if tr, sessionRef, ok := s.stamp(sessionid.Request{KSToken: ks}, traceref.LinkageNone, subagentRun{}); ok {
				e.Trace, e.SessionRef = withSDKRun(tr, sdkRun), sessionRef
			}
		}
	}
}

// spoolHarnessSession is the part of a hook spool record that names its
// session.
type spoolHarnessSession struct {
	HarnessKind      string `json:"harness_kind"`
	HarnessSessionID string `json:"harness_session_id"`
	// SessionID is the raw ks_ token (KEI_SESSION_ID); it is never sent.
	SessionID     string `json:"session_id"`
	SessionSource string `json:"session_source"`
	// AgentID and AgentType name the Claude Code subagent that made the
	// call; empty for the main agent.
	AgentID   string `json:"agent_id"`
	AgentType string `json:"agent_type"`
	// SpawnedBy is the harness that launched this harness (eng spec
	// spawned-harness-subagent §3), spooled by the hook from the KEI_PARENT
	// variables. Spool-only: the flush mapper never forwards it as itself.
	SpawnedBy *spoolSpawnedBy `json:"spawned_by"`
}

// spoolSpawnedBy is the spawned_by spool field: the three KEI_PARENT values,
// verbatim from the environment or the flags.
type spoolSpawnedBy struct {
	InstallationID string `json:"installation_id"`
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
}

// spawnedParent is the accepted parent of a spawned harness: all three IDs
// present and well formed (§7). An installation ID keeps its own format (a
// canonical lowercase UUID); the trace session and run follow the §1 wire
// rule for UUIDv7.
type spawnedParent struct {
	InstallationID uuid.UUID
	TraceSessionID uuid.UUID
	AgentRunID     uuid.UUID
}

// spawnedParentOf parses the spool field. ok is false when the record
// carries none, or a partial or malformed set, which is ignored (§7).
func spawnedParentOf(by *spoolSpawnedBy) (spawnedParent, bool) {
	if by == nil {
		return spawnedParent{}, false
	}
	installation, err := uuid.Parse(by.InstallationID)
	if err != nil || installation.String() != by.InstallationID {
		return spawnedParent{}, false
	}
	session, err := traceref.ParseID(by.TraceSessionID)
	if err != nil {
		return spawnedParent{}, false
	}
	run, err := traceref.ParseID(by.AgentRunID)
	if err != nil {
		return spawnedParent{}, false
	}
	return spawnedParent{InstallationID: installation, TraceSessionID: session, AgentRunID: run}, true
}

// spawnedRunKey is the run key of a spawned harness's root run, the same key
// the catalog keeps (eng spec spawned-harness-subagent §5): the parent run,
// the harness kind and the hashed session reference.
func spawnedRunKey(parentAgentRunID uuid.UUID, harnessKind, sessionRef string) string {
	return "spawned:" + parentAgentRunID.String() + ":" + harnessKind + ":" + sessionRef
}

var (
	traceKey      = []byte(`"trace"`)
	sessionRefKey = []byte(`"session_ref"`)
)

// stampHarness returns raw with "trace" and "session_ref" set from the
// record's session, or removed when stamping is off or the record names no
// session.
func (s *TraceStamper) stampHarness(raw json.RawMessage, active bool) json.RawMessage {
	var tr *traceref.TraceRef
	var sessionRef string
	if active {
		var sess spoolHarnessSession
		if json.Unmarshal(raw, &sess) == nil {
			if by, ok := spawnedParentOf(sess.SpawnedBy); ok && s.spawnedActive() && s.ownInstallationAccepts(by.InstallationID) {
				// A spawned harness: its records join their parent's trace
				// session (§6). The resolver is not asked to resolve any
				// key, so an inherited KEI_SESSION_ID never moves (§11).
				tr, sessionRef = s.stampSpawned(sess, by)
			} else {
				linkage, sub := traceref.LinkageUnknown, subagentRun{}
				if sess.HarnessKind == "claude" {
					// Claude Code names the subagent on every hook input inside
					// one (agent_id, agent_type); without them the record is the
					// main agent's, the root run.
					linkage = traceref.LinkageNone
					sub = subagentRun{NativeAgentID: sess.AgentID, AgentType: sess.AgentType}
				}
				tr, sessionRef, _ = s.stamp(sessionid.Request{
					HarnessKind:      sess.HarnessKind,
					HarnessSessionID: sess.HarnessSessionID,
					KSToken:          sess.SessionID,
					PIDFallback:      sess.SessionSource == sessionid.SourcePIDFallback,
				}, linkage, sub)
			}
		}
	}
	hasKeys := bytes.Contains(raw, traceKey) || bytes.Contains(raw, sessionRefKey)
	if tr == nil && !hasKeys {
		return raw
	}
	if !hasKeys {
		return appendTraceFields(raw, tr, sessionRef)
	}
	// Rare: the spool record already names the fields. Rewrite it so only the
	// stamp, or nothing, is sent.
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return raw
	}
	delete(fields, "trace")
	delete(fields, "session_ref")
	if tr != nil {
		fields["trace"], _ = json.Marshal(tr)
		if sessionRef != "" {
			fields["session_ref"], _ = json.Marshal(sessionRef)
		}
	}
	out, err := json.Marshal(fields)
	if err != nil {
		return raw
	}
	return out
}

// spawnedActive reports whether the catalog accepts the spawned fields at
// all: they need their own contract feature, on top of trace_ref_v1.
func (s *TraceStamper) spawnedActive() bool {
	return s.features != nil && s.features.Has(FeatureSpawnedRunsV1)
}

// stampSpawnedDecision stamps a decision record of a harness the SDK
// launched (eng spec spawned-harness-subagent §7): it joins its parent's
// trace session at the run the catalog keys spawned:<parent run>:<harness
// kind>:<caller session ref> (§5) — the same key the harness's own records
// use, so hook and decision records reach one run. ok is false when the
// record names no caller harness or session ref, or the stamp breaks the
// wire rule; the record then stamps as it did before spawned runs existed.
func (s *TraceStamper) stampSpawnedDecision(e *DecisionEvent, by spawnedParent, ks string) (*traceref.TraceRef, string, bool) {
	if e.CallerHarness == nil || e.CallerSessionRef == nil || *e.CallerHarness == "" || *e.CallerSessionRef == "" {
		return nil, "", false
	}
	key := spawnedRunKey(by.AgentRunID, canonicalHarnessKind(*e.CallerHarness), *e.CallerSessionRef)
	root, err := s.sessions.SpawnedRunID(by.TraceSessionID, key)
	if err != nil {
		return nil, "", false
	}
	r := traceref.TraceRef{
		TraceSessionID:      by.TraceSessionID,
		AgentRunID:          root,
		ParentAgentRunID:    &by.AgentRunID,
		Linkage:             traceref.LinkageSpawned,
		SpawnedByAgentRunID: &by.AgentRunID,
	}
	if r.Validate() != nil {
		return nil, "", false
	}
	sessionRef := ""
	if ks != "" {
		sessionRef = sessionid.KSRef(ks)
	}
	return &r, sessionRef, true
}

// ownInstallationAccepts reports whether a spawned harness's parent ran on
// this installation (§6). A parent from another installation, or an own
// installation not known yet, is ignored; the first rejection per parent
// installation is logged.
func (s *TraceStamper) ownInstallationAccepts(parent uuid.UUID) bool {
	own := ""
	if s.installation != nil {
		own = s.installation()
	}
	if ownID, err := uuid.Parse(own); err == nil && ownID == parent {
		return true
	}
	reason := "other installation"
	if own == "" {
		reason = "own installation not known yet"
	}
	s.warnMu.Lock()
	if s.warnedInstallations == nil {
		s.warnedInstallations = make(map[string]bool)
	}
	logged := s.warnedInstallations[parent.String()]
	s.warnedInstallations[parent.String()] = true
	s.warnMu.Unlock()
	if !logged {
		slog.Warn("trace stamping ignored a spawned harness's parent", "reason", reason,
			"parent_installation", parent.String())
	}
	return false
}

// stampSpawned stamps a record of a spawned harness: it joins its parent's
// trace session (§6) at a run keyed by the parent run, the harness kind and
// the hashed session reference (§5) — the same key for the harness's root
// records and its decisions, so both reach one run. A subagent record keeps
// the hook linkage, keyed by its native ID in the parent session's map, its
// parent the child's root run (§8).
func (s *TraceStamper) stampSpawned(sess spoolHarnessSession, by spawnedParent) (*traceref.TraceRef, string) {
	kind := canonicalHarnessKind(sess.HarnessKind)
	key := spawnedRunKey(by.AgentRunID, kind, hookCallerSessionRef(sess.HarnessSessionID))
	root, err := s.sessions.SpawnedRunID(by.TraceSessionID, key)
	if err != nil {
		return nil, ""
	}
	r := traceref.TraceRef{
		TraceSessionID:      by.TraceSessionID,
		AgentRunID:          root,
		ParentAgentRunID:    &by.AgentRunID,
		Linkage:             traceref.LinkageSpawned,
		SpawnedByAgentRunID: &by.AgentRunID,
	}
	if sess.AgentID != "" && sess.AgentID != sessionid.RootRun {
		sub, err := s.sessions.SpawnedRunID(by.TraceSessionID, sess.AgentID)
		if err != nil {
			return nil, ""
		}
		childRoot := root // a copy, so root runs do not pay for the pointer
		r.AgentRunID, r.ParentAgentRunID, r.Linkage = sub, &childRoot, traceref.LinkageHook
		r.NativeAgentID, r.AgentType = sess.AgentID, sess.AgentType
	}
	if !s.features.Has(FeatureSubagentFieldsV1) {
		r = r.WithoutSubagentFields()
	}
	if r.Validate() != nil {
		// Over-long native fields are display-only: drop them, keep the run.
		r = r.WithoutSubagentFields()
		if r.Validate() != nil {
			return nil, ""
		}
	}
	if sess.SessionID != "" {
		return &r, sessionid.KSRef(sess.SessionID)
	}
	return &r, ""
}

// appendTraceFields adds "trace" and "session_ref" to raw, a JSON object
// without either key, by splicing them in before its closing brace: cheaper
// than decoding the whole record into a map and encoding it again.
func appendTraceFields(raw json.RawMessage, tr *traceref.TraceRef, sessionRef string) json.RawMessage {
	body := bytes.TrimRight(raw, " \t\r\n")
	if len(body) < 2 || body[len(body)-1] != '}' {
		return raw
	}
	trJSON, err := json.Marshal(tr)
	if err != nil {
		return raw
	}
	out := make([]byte, 0, len(body)+len(trJSON)+64)
	out = append(out, body[:len(body)-1]...)
	if len(bytes.TrimSpace(body[1:len(body)-1])) > 0 {
		out = append(out, ',')
	}
	out = append(out, `"trace":`...)
	out = append(out, trJSON...)
	if sessionRef != "" {
		ref, err := json.Marshal(sessionRef)
		if err != nil {
			return raw
		}
		out = append(out, `,"session_ref":`...)
		out = append(out, ref...)
	}
	return append(out, '}')
}
