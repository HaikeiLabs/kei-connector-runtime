// Package shellpolicy parses a small, deliberately strict shell grammar and
// combines per-stage policy verdicts for it. It knows nothing about any policy
// engine: callers supply the per-stage evaluation.
package shellpolicy

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Limits on the grammar Parse accepts.
const (
	MaxCommandBytes = 4096
	MaxStages       = 16
)

// Verdict is one stage's policy outcome.
type Verdict int

const (
	// Allow means a policy explicitly permits the stage.
	Allow Verdict = iota
	// Unmatched means no policy applies to the stage.
	Unmatched
	// Deny means a policy refuses the stage.
	Deny
)

// Evaluate runs eval on each stage and combines the results with precedence
// Deny > Unmatched > Allow. It returns the decision of the first denying stage
// (stopping there), else of the first unmatched stage, else of the first
// stage. stages must be non-empty, as Parse guarantees.
func Evaluate[D any](stages [][]string, eval func(argv []string) (D, Verdict)) D {
	d, _ := EvaluateWithStage(stages, eval)
	return d
}

// EvaluateWithStage is Evaluate plus the 1-based stage whose decision it
// returned for a deny or an unmatched line; 0 when every stage is allowed.
func EvaluateWithStage[D any](stages [][]string, eval func(argv []string) (D, Verdict)) (D, int) {
	var first, unmatched D
	haveFirst, unmatchedStage := false, 0
	for i, argv := range stages {
		d, v := eval(argv)
		switch v {
		case Allow:
		case Unmatched:
			if unmatchedStage == 0 {
				unmatched, unmatchedStage = d, i+1
			}
		default:
			return d, i + 1
		}
		if !haveFirst {
			first, haveFirst = d, true
		}
	}
	if unmatchedStage > 0 {
		return unmatched, unmatchedStage
	}
	return first, 0
}

// DiagnosticCode is a bounded, stable category for why Parse rejected input.
// It deliberately contains neither command text nor offsets into the command.
type DiagnosticCode string

const (
	DiagnosticInvalidInput                DiagnosticCode = "invalid_input"
	DiagnosticInputTooLarge               DiagnosticCode = "input_too_large"
	DiagnosticControlCharacter            DiagnosticCode = "control_character"
	DiagnosticMalformedQuoting            DiagnosticCode = "malformed_quoting"
	DiagnosticParameterExpansion          DiagnosticCode = "parameter_expansion"
	DiagnosticCommandSubstitution         DiagnosticCode = "command_substitution"
	DiagnosticBacktickSubstitution        DiagnosticCode = "backtick_substitution"
	DiagnosticUnsupportedRedirection      DiagnosticCode = "unsupported_redirection"
	DiagnosticUnsupportedGrouping         DiagnosticCode = "unsupported_grouping"
	DiagnosticUnsupportedGlob             DiagnosticCode = "unsupported_glob"
	DiagnosticUnsupportedBackground       DiagnosticCode = "unsupported_background"
	DiagnosticUnsupportedTildeExpansion   DiagnosticCode = "tilde_expansion"
	DiagnosticUnsupportedHistoryExpansion DiagnosticCode = "history_expansion"
	DiagnosticUnsupportedShellComment     DiagnosticCode = "shell_comment"
	DiagnosticInvalidCommandStructure     DiagnosticCode = "invalid_command_structure"
)

// Parse tokenizes a command into stages split on unquoted && || ; | and
// newlines. Blank lines are ignored, and a newline after an operator continues
// the line. A # that starts an unquoted word begins a comment to the end of
// the line, as in the shell, so nothing after it runs.
// Words follow shell quoting: single quotes are literal; double quotes reject
// $ and ` and keep a backslash literal except before $ ` " and \; an unquoted
// backslash escapes one character. The only redirects
// accepted (and dropped from argv) are 2>&1 and >, 1>, 2> to /dev/null.
// Everything else rejects the whole line rather than guess shell semantics.
// It is not a general shell parser.
func Parse(command string) ([][]string, bool) {
	stages, diagnostic := ParseWithDiagnostic(command)
	return stages, diagnostic == ""
}

// ParseWithDiagnostic is Parse with a bounded category for rejected input.
// Success returns an empty diagnostic. The parser never returns input text.
func ParseWithDiagnostic(command string) ([][]string, DiagnosticCode) {
	stages, code, _ := ParseWithStage(command)
	return stages, code
}

// ParseWithStage is ParseWithDiagnostic plus the 1-based stage the rejected
// construct is in (0 when the input is refused as a whole, or accepted). The
// stage number is the only position it gives: never an offset or input text.
func ParseWithStage(command string) ([][]string, DiagnosticCode, int) {
	if command == "" || !utf8.ValidString(command) {
		return nil, DiagnosticInvalidInput, 0
	}
	if len(command) > MaxCommandBytes {
		return nil, DiagnosticInputTooLarge, 0
	}
	runes := []rune(command)
	var (
		stages  [][]string
		argv    []string
		word    strings.Builder
		started bool // a word is open, possibly empty (e.g. "")
		literal bool // the open word held a quote or escape, so it is never a redirect fd
		// pendingOp: the last stage ended at an operator, so another stage
		// must follow. redirected: the open stage has a redirect, so it must
		// also have a command.
		pendingOp, redirected bool
	)
	flushWord := func() {
		if started {
			argv = append(argv, word.String())
			word.Reset()
			started, literal = false, false
		}
	}
	endStage := func() bool {
		flushWord()
		if len(argv) == 0 || len(stages) == MaxStages {
			return false
		}
		stages = append(stages, argv)
		argv = nil
		pendingOp, redirected = false, false
		return true
	}
	// boundary reports whether a redirect may end before runes[j].
	boundary := func(j int) bool {
		return j >= len(runes) || strings.ContainsRune(" ;&|", runes[j])
	}
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		if r == '\n' {
			// A newline ends a stage like ;. An empty line, or one after an
			// operator, adds nothing.
			flushWord()
			if len(argv) > 0 {
				if !endStage() {
					return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
				}
			} else if redirected {
				return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
			}
			continue
		}
		if unicode.IsControl(r) {
			return nil, DiagnosticControlCharacter, len(stages) + 1
		}
		switch r {
		case '\\':
			i++
			if i == len(runes) {
				return nil, DiagnosticMalformedQuoting, len(stages) + 1
			}
			if unicode.IsControl(runes[i]) {
				return nil, DiagnosticControlCharacter, len(stages) + 1
			}
			word.WriteRune(runes[i])
			started, literal = true, true
		case '\'':
			started, literal = true, true
			for i++; i < len(runes) && runes[i] != '\''; i++ {
				if unicode.IsControl(runes[i]) {
					return nil, DiagnosticControlCharacter, len(stages) + 1
				}
				word.WriteRune(runes[i])
			}
			if i == len(runes) {
				return nil, DiagnosticMalformedQuoting, len(stages) + 1
			}
		case '"':
			started, literal = true, true
			for i++; i < len(runes) && runes[i] != '"'; i++ {
				if unicode.IsControl(runes[i]) {
					return nil, DiagnosticControlCharacter, len(stages) + 1
				}
				if runes[i] == '$' || runes[i] == '`' {
					return nil, expansionDiagnostic(runes, i), len(stages) + 1
				}
				if runes[i] == '\\' {
					// As in the shell, a backslash escapes only $ ` " and \
					// inside double quotes; before anything else it is literal.
					if i+1 == len(runes) {
						return nil, DiagnosticMalformedQuoting, len(stages) + 1
					}
					switch next := runes[i+1]; {
					case unicode.IsControl(next):
						return nil, DiagnosticControlCharacter, len(stages) + 1
					case next == '$' || next == '`' || next == '"' || next == '\\':
						i++
						word.WriteRune(next)
						continue
					}
				}
				word.WriteRune(runes[i])
			}
			if i == len(runes) {
				return nil, DiagnosticMalformedQuoting, len(stages) + 1
			}
		case ' ':
			flushWord()
		case ';':
			if !endStage() {
				return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
			}
			pendingOp = true
		case '|':
			if i+1 < len(runes) && runes[i+1] == '|' {
				i++
			}
			if !endStage() {
				return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
			}
			pendingOp = true
		case '&':
			// Only && joins stages; a lone & backgrounds, &> redirects.
			if i+1 >= len(runes) || runes[i+1] != '&' {
				if i+1 < len(runes) && runes[i+1] == '>' {
					return nil, DiagnosticUnsupportedRedirection, len(stages) + 1
				}
				return nil, DiagnosticUnsupportedBackground, len(stages) + 1
			}
			i++
			if !endStage() {
				return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
			}
			pendingOp = true
		case '>':
			fd := word.String()
			if started && (literal || (fd != "1" && fd != "2")) {
				return nil, DiagnosticUnsupportedRedirection, len(stages) + 1
			}
			j := i + 1
			if j < len(runes) && runes[j] == '&' {
				// Only 2>&1.
				if fd != "2" || j+1 >= len(runes) || runes[j+1] != '1' || !boundary(j+2) {
					return nil, DiagnosticUnsupportedRedirection, len(stages) + 1
				}
				i = j + 1
			} else {
				for j < len(runes) && runes[j] == ' ' {
					j++
				}
				const devNull = "/dev/null"
				end := j + len(devNull)
				if end > len(runes) || string(runes[j:end]) != devNull || !boundary(end) {
					return nil, DiagnosticUnsupportedRedirection, len(stages) + 1
				}
				i = end - 1
			}
			word.Reset()
			started, literal = false, false
			redirected = true
		case '<':
			return nil, DiagnosticUnsupportedRedirection, len(stages) + 1
		case '$', '`':
			return nil, expansionDiagnostic(runes, i), len(stages) + 1
		case '(', ')', '{', '}':
			return nil, DiagnosticUnsupportedGrouping, len(stages) + 1
		case '*', '?', '[', ']':
			return nil, DiagnosticUnsupportedGlob, len(stages) + 1
		case '~':
			return nil, DiagnosticUnsupportedTildeExpansion, len(stages) + 1
		case '!':
			return nil, DiagnosticUnsupportedHistoryExpansion, len(stages) + 1
		case '#':
			// Only a # that starts a word begins a comment; inside a word
			// (a#b) it is refused rather than guessed.
			if started {
				return nil, DiagnosticUnsupportedShellComment, len(stages) + 1
			}
			for i+1 < len(runes) && runes[i+1] != '\n' {
				i++
				if unicode.IsControl(runes[i]) {
					return nil, DiagnosticControlCharacter, len(stages) + 1
				}
			}
		default:
			word.WriteRune(r)
			started = true
		}
	}
	flushWord()
	if len(argv) == 0 && len(stages) > 0 && !pendingOp && !redirected {
		// The input ended after a newline or a comment.
		return stages, "", 0
	}
	if !endStage() {
		return nil, DiagnosticInvalidCommandStructure, len(stages) + 1
	}
	return stages, "", 0
}

func expansionDiagnostic(runes []rune, i int) DiagnosticCode {
	if runes[i] == '`' {
		return DiagnosticBacktickSubstitution
	}
	if i+1 < len(runes) && runes[i+1] == '(' {
		return DiagnosticCommandSubstitution
	}
	return DiagnosticParameterExpansion
}
