package outcome

// Observation is what the runtime saw of one tool call. It carries flags, not
// error values, so no raw error text can reach a classification.
type Observation struct {
	// Denied is set when policy denied the call; nothing ran.
	Denied bool
	// Cancelled is set when the call was cancelled before it completed.
	Cancelled bool
	// TimedOut is set when the call hit its deadline.
	TimedOut bool
	// TransportFailed is set when the tool or connector could not be reached.
	TransportFailed bool
	// Completed is set when a completion was observed.
	Completed bool
	// ExitCode is the tool's exit status; read only when Completed is set.
	ExitCode int
	// UnrecognizedError is set for an error that fits none of the above.
	UnrecognizedError bool
}

// Classify maps an Observation to the shared vocabulary. When several flags
// are set the first match wins, in this order: deny, cancel, timeout,
// transport failure, non-zero exit, unrecognised error, completion. With no
// flag set, no completion was observed and the outcome is unknown.
func Classify(o Observation) (Outcome, ErrorCategory, ErrorCode) {
	switch {
	case o.Denied:
		return OutcomeDenied, CategoryPolicy, ""
	case o.Cancelled:
		return OutcomeCancelled, "", ErrorCancelled
	case o.TimedOut:
		return OutcomeError, CategoryTimeout, ErrorTimeout
	case o.TransportFailed:
		return OutcomeError, CategoryTransport, ErrorUnavailable
	case o.Completed && o.ExitCode != 0:
		return OutcomeError, CategoryTool, ErrorExecutionFailed
	case o.UnrecognizedError:
		return OutcomeError, CategoryInternal, ErrorUnknown
	case o.Completed:
		return OutcomeSuccess, "", ""
	default:
		return OutcomeUnknown, "", ""
	}
}
