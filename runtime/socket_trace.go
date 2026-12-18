package runtime

import (
	"errors"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
)

// socketTrace is the SDK's own agent run on a socket request (ADR-054 I8,
// Agentware CallerContext): a root run with linkage none, or a Delegate()d
// run with its parent and linkage sdk. It has no trace_session_id: the
// daemon is the only writer of trace sessions, so the collector adds it
// (TraceStamper). It is audit metadata, never a policy input.
//
// The decision record is spooled with this object as its "trace"; it decodes
// there as a TraceRef with no trace session.
type socketTrace struct {
	AgentRunID       string           `json:"agent_run_id"`
	ParentAgentRunID string           `json:"parent_agent_run_id,omitempty"`
	Linkage          traceref.Linkage `json:"linkage"`
}

// validate checks the §1 wire rule on the run IDs and that linkage says what
// the parent says. A nil trace is valid: trace is optional. Errors name the
// field, never its value.
func (t *socketTrace) validate() error {
	if t == nil {
		return nil
	}
	if _, err := traceref.ParseID(t.AgentRunID); err != nil {
		return errors.New("trace.agent_run_id must be a lowercase UUIDv7")
	}
	if t.ParentAgentRunID == "" {
		if t.Linkage != traceref.LinkageNone {
			return errors.New("trace.linkage must be none without a parent_agent_run_id")
		}
		return nil
	}
	if _, err := traceref.ParseID(t.ParentAgentRunID); err != nil {
		return errors.New("trace.parent_agent_run_id must be a lowercase UUIDv7")
	}
	if t.ParentAgentRunID == t.AgentRunID {
		return errors.New("trace.parent_agent_run_id must differ from agent_run_id")
	}
	if t.Linkage != traceref.LinkageSDK {
		return errors.New("trace.linkage must be sdk with a parent_agent_run_id")
	}
	return nil
}

// withSDKRun puts the run the SDK reported (spooled, nil when it reported
// none) in place of the root run on stamped, the daemon's fresh trace for a
// decision's session, and returns it. The trace session stays the daemon's. A
// spooled run that breaks the wire rule is ignored, so it can never be sent.
func withSDKRun(stamped, spooled *traceref.TraceRef) *traceref.TraceRef {
	if spooled == nil {
		return stamped
	}
	root := *stamped
	stamped.AgentRunID, stamped.ParentAgentRunID, stamped.Linkage = spooled.AgentRunID, spooled.ParentAgentRunID, spooled.Linkage
	if stamped.Validate() != nil {
		*stamped = root
	}
	return stamped
}
