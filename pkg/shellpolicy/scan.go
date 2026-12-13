package shellpolicy

import (
	"strings"
	"unicode"
)

// CandidateCommands returns every word sequence a shell could run from a line
// the parser refuses, for a deny check only: a deny target written anywhere in
// the line, including inside a substitution, backticks or a subshell, starts
// one of the returned sequences. It is deliberately loose. Every shell
// operator, grouping and expansion character ends a sequence; quotes and
// backslashes are dropped from words, so "r"m and r\m read as rm; a command
// word with a slash is reduced to its last element, so /bin/rm reads as rm. It never
// decides an allow, and it cannot see commands built at run time (variables,
// eval, encoded text). Input over MaxCommandBytes returns nil.
func CandidateCommands(raw string) [][]string {
	if raw == "" || len(raw) > MaxCommandBytes {
		return nil
	}
	var (
		cands [][]string
		words []string
	)
	flush := func() {
		// Each word may be the command: shorten only that word to its
		// last path element, and keep its arguments as written.
		for i := range words {
			cand := append([]string{commandName(words[i])}, words[i+1:]...)
			cands = append(cands, cand)
		}
		words = nil
	}
	for _, field := range strings.FieldsFunc(raw, func(r rune) bool { return strings.ContainsRune(";&|(){}<>`$", r) || unicode.IsControl(r) && r != '\t' }) {
		for _, w := range strings.FieldsFunc(field, func(r rune) bool { return r == ' ' || r == '\t' }) {
			w = strings.NewReplacer(`'`, "", `"`, "", `\`, "").Replace(w)
			if w != "" {
				words = append(words, w)
			}
		}
		flush()
	}
	return cands
}

// commandName is the last element of a command word that is a path.
func commandName(word string) string {
	if i := strings.LastIndexByte(word, '/'); i >= 0 && i < len(word)-1 {
		return word[i+1:]
	}
	return word
}
