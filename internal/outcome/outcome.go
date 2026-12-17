// Package outcome holds the one bounded vocabulary for how a tool call ended,
// shared by the audit flush (ADR-054 I3) and the diagnostics exporter. It is a
// leaf package: it imports nothing from internal/, so any internal package can
// depend on it without a cycle.
//
// An Outcome is either an observed completion (success, error, cancelled) or
// the audit record of a policy deny (denied). unknown means no completion was
// observed; it must not be synthesized into success or error, and on the
// audit wire the outcome field is omitted rather than sent as unknown.
//
// Each consumer decides which values it accepts. Diagnostics stays strict: it
// accepts only success, error and unknown, so a deny or a cancel is never a
// diagnostics tool outcome. Raw error text never goes on either wire; only an
// ErrorCategory and an ErrorCode do. Classify is the single mapping from what
// the runtime observed to these values. See docs/outcome-vocabulary.md.
package outcome

// Outcome is how a tool call ended.
type Outcome string

const (
	OutcomeSuccess   Outcome = "success"
	OutcomeError     Outcome = "error"
	OutcomeDenied    Outcome = "denied"
	OutcomeCancelled Outcome = "cancelled"
	OutcomeUnknown   Outcome = "unknown"
)

// Valid reports whether o is one of the Outcome constants.
func (o Outcome) Valid() bool {
	switch o {
	case OutcomeSuccess, OutcomeError, OutcomeDenied, OutcomeCancelled, OutcomeUnknown:
		return true
	default:
		return false
	}
}

// ErrorCategory says which layer a failure or deny came from. It is set for
// the outcomes error and denied, and empty otherwise.
type ErrorCategory string

const (
	CategoryPolicy    ErrorCategory = "policy"
	CategoryTool      ErrorCategory = "tool"
	CategoryTransport ErrorCategory = "transport"
	CategoryTimeout   ErrorCategory = "timeout"
	CategoryInternal  ErrorCategory = "internal"
)

// Valid reports whether c is one of the ErrorCategory constants.
func (c ErrorCategory) Valid() bool {
	switch c {
	case CategoryPolicy, CategoryTool, CategoryTransport, CategoryTimeout, CategoryInternal:
		return true
	default:
		return false
	}
}

// ErrorCode is a bounded failure classification, never an exception message.
// Its values are already on the diagnostics wire and in kei-observability, so
// an unrecognised error is unknown (not "other").
type ErrorCode string

const (
	ErrorTimeout         ErrorCode = "timeout"
	ErrorCancelled       ErrorCode = "cancelled"
	ErrorExecutionFailed ErrorCode = "execution_failed"
	ErrorUnavailable     ErrorCode = "unavailable"
	ErrorUnknown         ErrorCode = "unknown"
)

// Valid reports whether c is one of the ErrorCode constants.
func (c ErrorCode) Valid() bool {
	switch c {
	case ErrorTimeout, ErrorCancelled, ErrorExecutionFailed, ErrorUnavailable, ErrorUnknown:
		return true
	default:
		return false
	}
}
