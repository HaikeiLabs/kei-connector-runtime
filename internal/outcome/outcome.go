// Package outcome holds the bounded vocabulary for observed tool-execution
// completions. It is a leaf package: it imports nothing from internal/, so
// any internal package can depend on it without a cycle.
package outcome

// Outcome describes an observed tool-execution completion. It must not be
// synthesized from an authorization decision or a missing completion hook.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeError   Outcome = "error"
	OutcomeUnknown Outcome = "unknown"
)

// ErrorCode is a bounded execution-failure classification, never an
// exception message. Authorization decisions are emitted through a separate
// audit signal and are not tool outcomes.
type ErrorCode string

const (
	ErrorTimeout         ErrorCode = "timeout"
	ErrorCancelled       ErrorCode = "cancelled"
	ErrorExecutionFailed ErrorCode = "execution_failed"
	ErrorUnavailable     ErrorCode = "unavailable"
	ErrorUnknown         ErrorCode = "unknown"
)
