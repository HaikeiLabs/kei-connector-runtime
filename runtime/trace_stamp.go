package runtime

import (
	"bytes"
	"encoding/json"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/sessionid"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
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
}

// NewTraceStamper returns a stamper that resolves sessions with sessions and
// reads the catalog's contract features from features. A nil sessions
// resolver disables stamping.
func NewTraceStamper(sessions *sessionid.Resolver, features FeatureSource) *TraceStamper {
	return &TraceStamper{sessions: sessions, features: features}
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
		e.Trace, e.SessionRef = nil, ""
		if !active {
			continue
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
