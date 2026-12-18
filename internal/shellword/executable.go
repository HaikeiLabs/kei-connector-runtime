// Package shellword names the executable of a shell command for audit
// records, without recording anything the command was given.
package shellword

import (
	"regexp"
	"strings"
	"unicode"
)

// assignment matches the name and operator of a variable assignment at the
// start of a word: NAME=, NAME+= or NAME[index]=.
var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^\]\s]*\])?\+?=`)

// Executable returns the first word of command that names a program, as
// written, skipping environment assignments before it (NAME=value tool).
// It returns "" when there is none, or when it cannot tell where a value
// ends (a substitution, an unclosed quote), so no part of a value is ever
// returned. It is not a shell parser and must not decide a policy.
func Executable(command string) string {
	rest := command
	for {
		rest = skipSeparators(rest)
		prefix := assignment.FindString(rest)
		if prefix == "" {
			break
		}
		var ok bool
		if rest, ok = skipValue(rest[len(prefix):]); !ok {
			return ""
		}
	}
	word := rest
	if end := strings.IndexFunc(rest, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(";&|<>()", r)
	}); end >= 0 {
		word = rest[:end]
	}
	// A bare $ is what is left of a substitution, $(...). A word with = is
	// an assignment this function did not recognize, such as a quoted one.
	if word == "$" || strings.Contains(word, "=") {
		return ""
	}
	return word
}

// skipSeparators drops what may stand before a command: blanks, line
// continuations, command separators and an opening subshell.
func skipSeparators(s string) string {
	for {
		trimmed := strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(";&|(", r) })
		trimmed = strings.TrimPrefix(trimmed, "\\\n")
		if trimmed == s {
			return s
		}
		s = trimmed
	}
}

// skipValue returns s after the assignment value it starts with. ok is false
// when the end of the value is uncertain.
func skipValue(s string) (rest string, ok bool) {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case ' ', '\t', '\n', ';', '&', '|', ')':
			return s[i:], true
		case '\\':
			i++
		case '\'':
			end := strings.IndexByte(s[i+1:], '\'')
			if end < 0 {
				return "", false
			}
			i += end + 1
		case '"':
			for i++; i < len(s) && s[i] != '"'; i++ {
				switch {
				case s[i] == '\\':
					i++
				case startsSubstitution(s[i:]):
					return "", false
				}
			}
			if i >= len(s) {
				return "", false
			}
		case '(', '<', '>':
			return "", false
		default:
			if startsSubstitution(s[i:]) {
				return "", false
			}
		}
	}
	return "", true
}

// startsSubstitution reports whether s starts an expansion that can hold
// blanks: `...`, $(...), ${...}, $[...], $'...' or $"...". A plain $NAME
// cannot.
func startsSubstitution(s string) bool {
	return s[0] == '`' || s[0] == '$' && len(s) > 1 && strings.IndexByte("({['\"", s[1]) >= 0
}
