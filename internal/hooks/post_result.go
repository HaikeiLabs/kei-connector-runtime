package hooks

import (
	"strconv"
	"strings"
)

// postResult is what a harness's post-tool callback established about how a
// call ended (ADR-054 I3). It holds only bounded values: never the error
// text, tool output, or anything else from the payload. The daemon's
// collector maps it to outcome, error_category and error_code with
// outcome.Classify, and sends them only to a catalog that advertises
// outcome_v1.
//
// A post record carries a result only when its callback says whether the
// call succeeded (Claude Code's PostToolUse and PostToolUseFailure, Codex's
// success-only PostToolUse). OpenCode's after callback does not, so its post
// record has none and no outcome is sent for it.
type postResult struct {
	// ExitCode is the shell exit status Claude Code reports as the first
	// line ("Exit code N") of a failed Bash or PowerShell call's error.
	ExitCode *int `json:"exit_code,omitempty"`
	// TimedOut is set when the error says the command timed out.
	TimedOut bool `json:"timed_out,omitempty"`
	// Interrupted is the callback's is_interrupt: the call was aborted.
	Interrupted bool `json:"interrupted,omitempty"`
	// DurationMs is the harness's measured duration, when it gives one.
	DurationMs *int64 `json:"duration_ms,omitempty"`
}

const (
	exitCodePrefix = "Exit code "
	timeoutPrefix  = "Command timed out after"
	// maxErrorLines bounds the scan for the timeout line in a long error.
	maxErrorLines = 64
)

// claudePostResult reads the result of a Claude Code PostToolUse or
// PostToolUseFailure callback; nil for any other event.
func claudePostResult(in ToolInput) *postResult {
	switch {
	case strings.EqualFold(in.EventName, "PostToolUse"):
		return &postResult{DurationMs: validDuration(in.DurationMs)}
	case strings.EqualFold(in.EventName, "PostToolUseFailure"):
		r := &postResult{Interrupted: in.IsInterrupt, DurationMs: validDuration(in.DurationMs)}
		r.ExitCode, r.TimedOut = scanFailure(in.Error)
		return r
	default:
		return nil
	}
}

// scanFailure reads the documented markers of a Claude Code failure: an
// "Exit code N" first line and a "Command timed out after ..." line. The
// rest of the text is display text and is dropped.
func scanFailure(text string) (exitCode *int, timedOut bool) {
	for i, line := range strings.SplitN(text, "\n", maxErrorLines) {
		line = strings.TrimSpace(line)
		if i == 0 {
			if digits, ok := strings.CutPrefix(line, exitCodePrefix); ok && len(digits) <= 10 {
				if n, err := strconv.Atoi(digits); err == nil {
					exitCode = &n
				}
			}
		}
		if strings.HasPrefix(line, timeoutPrefix) {
			timedOut = true
		}
	}
	return exitCode, timedOut
}

func validDuration(ms *int64) *int64 {
	if ms == nil || *ms < 0 {
		return nil
	}
	return ms
}
