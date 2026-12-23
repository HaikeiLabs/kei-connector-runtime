// Package traceref is the TraceRef audit-record field (ADR-054, eng spec
// id-through-line §4): where one record sits in the session and agent-run
// tree. The wire schema is defined once, in docs/contracts/trace_ref.json;
// docs/contracts/golden/trace_ref.json is its golden example.
package traceref

import (
	"fmt"

	"github.com/google/uuid"
)

// Linkage records how Kei learned a run's parent, and nothing else.
type Linkage string

const (
	// LinkageNone: a root run, with no parent.
	LinkageNone Linkage = "none"
	// LinkageHook: the parent came from harness hook events.
	LinkageHook Linkage = "hook"
	// LinkageSDK: the parent came from the SDK (Agentware Delegate).
	LinkageSDK Linkage = "sdk"
	// LinkageSpawned: every record of a harness another harness launched,
	// the parent being the launching run. The parent run must also be the
	// launching harness's own installation, checked by the daemon.
	LinkageSpawned Linkage = "spawned"
	// LinkageUnknown: the harness cannot say whether a parent exists.
	LinkageUnknown Linkage = "unknown"
)

// Length limits from docs/contracts/trace_ref.json.
const (
	MaxNativeAgentID = 256
	MaxAgentType     = 128
)

// TraceRef is the "trace" object on decision, harness_tool and credential
// records. IDs are UUIDv7; uuid.UUID encodes them in the §1 wire form
// (lowercase, hyphenated, 36 characters).
type TraceRef struct {
	TraceSessionID   uuid.UUID  `json:"trace_session_id"`
	AgentRunID       uuid.UUID  `json:"agent_run_id"`
	ParentAgentRunID *uuid.UUID `json:"parent_agent_run_id,omitempty"`
	// SpawnedByAgentRunID is the run of the harness that launched this
	// harness, on every record of a spawned harness, its own subagents
	// included. Linkage alone is not enough: a subagent inside a spawned
	// harness has linkage hook. A catalog accepts it only with contract
	// feature spawned_runs_v1.
	SpawnedByAgentRunID *uuid.UUID `json:"spawned_by_agent_run_id,omitempty"`
	Linkage             Linkage    `json:"linkage"`
	// NativeAgentID and AgentType are the harness's own subagent fields. A
	// catalog accepts them only with contract feature subagent_fields_v1.
	NativeAgentID string `json:"native_agent_id,omitempty"`
	AgentType     string `json:"agent_type,omitempty"`
	// Traceparent is W3C Trace Context, for correlation only.
	Traceparent string `json:"traceparent,omitempty"`
}

// Validate checks the §1 wire rule (version 7, RFC 9562 variant) on every
// ID and the linkage vocabulary. A catalog skips a record that breaks it
// with INVALID_TRACE_REF, so the runtime never sends one.
func (t TraceRef) Validate() error {
	if err := checkV7("trace_session_id", t.TraceSessionID); err != nil {
		return err
	}
	if err := checkV7("agent_run_id", t.AgentRunID); err != nil {
		return err
	}
	if t.ParentAgentRunID != nil {
		if err := checkV7("parent_agent_run_id", *t.ParentAgentRunID); err != nil {
			return err
		}
	}
	if t.SpawnedByAgentRunID != nil {
		if err := checkV7("spawned_by_agent_run_id", *t.SpawnedByAgentRunID); err != nil {
			return err
		}
	}
	if len(t.NativeAgentID) > MaxNativeAgentID || len(t.AgentType) > MaxAgentType {
		return fmt.Errorf("traceref: native_agent_id or agent_type is longer than %d or %d bytes", MaxNativeAgentID, MaxAgentType)
	}
	switch t.Linkage {
	case LinkageNone, LinkageHook, LinkageSDK, LinkageSpawned, LinkageUnknown:
		return nil
	default:
		return fmt.Errorf("traceref: linkage %q is not none, hook, sdk, spawned or unknown", t.Linkage)
	}
}

// ParseID parses s under the §1 wire rule: the lowercase, hyphenated,
// 36-character form of a version 7, RFC 9562 variant UUID. Uppercase, braces,
// "urn:uuid:" and unhyphenated forms are rejected.
func ParseID(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.Nil, fmt.Errorf("traceref: %q is not a UUID", s)
	}
	if id.String() != s {
		return uuid.Nil, fmt.Errorf("traceref: %q is not in the lowercase hyphenated form", s)
	}
	if err := checkV7("id", id); err != nil {
		return uuid.Nil, err
	}
	return id, nil
}

func checkV7(field string, id uuid.UUID) error {
	if id.Version() != 7 || id.Variant() != uuid.RFC4122 {
		return fmt.Errorf("traceref: %s %s is not a UUIDv7", field, id)
	}
	return nil
}

// WithoutSubagentFields returns t without native_agent_id and agent_type,
// for a catalog that does not advertise subagent_fields_v1.
func (t TraceRef) WithoutSubagentFields() TraceRef {
	t.NativeAgentID, t.AgentType = "", ""
	return t
}
