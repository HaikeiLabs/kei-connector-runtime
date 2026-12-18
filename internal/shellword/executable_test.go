package shellword

import (
	"strings"
	"testing"
)

func TestExecutable(t *testing.T) {
	const v = "fake-value"
	for _, tc := range []struct{ command, want string }{
		// No assignment: the first word, as written.
		{"git status", "git"},
		{"/usr/bin/git status", "/usr/bin/git"},
		{"  \n\tls", "ls"},
		{"$EDITOR file", "$EDITOR"},
		{"ls;pwd", "ls"},
		{"", ""},
		// The assignment is an argument, so the command is the word before it.
		{"env NAME=" + v + " tool", "env"},
		{"export NAME=" + v, "export"},
		// Leading assignments are skipped.
		{"NAME=" + v + " tool", "tool"},
		{"A=1 _B2=" + v + " tool", "tool"},
		{"NAME= tool", "tool"},
		{"NAME+=" + v + " tool", "tool"},
		{"NAME[0]=" + v + " tool", "tool"},
		{"NAME=$OTHER tool", "tool"},
		{"NAME='a " + v + "' tool", "tool"},
		{`NAME="a \" ` + v + `" tool`, "tool"},
		{`NAME=a\ ` + v + " tool", "tool"},
		{"NAME='a\n" + v + "' tool", "tool"},
		{"NAME=" + v + " \\\n  tool", "tool"},
		{"NAME=" + v + "; tool", "tool"},
		{"NAME=" + v + "&&tool", "tool"},
		{"NAME=" + v + "\ntool", "tool"},
		{"(NAME=" + v + " tool)", "tool"},
		// No executable, or none that can be told apart from a value.
		{"NAME=" + v, ""},
		{"NAME=$(get " + v + ") tool", ""},
		{"NAME=`get " + v + "` tool", ""},
		{"NAME=\"$(get " + v + ")\" tool", ""},
		{"NAME=${X:-a " + v + "} tool", ""},
		{`NAME=$'a\' ` + v + `' tool`, ""},
		{"NAME=(a " + v + ") tool", ""},
		{"NAME='a " + v, ""},
		{`NAME="a ` + v, ""},
		{"NAME=" + v + " >out tool", ""},
		{`"NAME=` + v + `" tool`, ""},
		{"$(NAME=" + v + " tool)", ""},
		{"ls;NAME=" + v, "ls"},
	} {
		got := Executable(tc.command)
		if got != tc.want {
			t.Errorf("Executable(%q) = %q, want %q", tc.command, got, tc.want)
		}
		if strings.Contains(got, v) {
			t.Errorf("Executable(%q) returned an assignment's value", tc.command)
		}
	}
}

// Whatever follows a leading assignment, its value is never returned.
func FuzzExecutableNeverReturnsAnAssignment(f *testing.F) {
	for _, s := range []string{"NAME=x tool", `A="b c" d`, "A=$(b c) d", "(A=b c)", "a;B=c", `A=\`, "A=$'b' c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, command string) {
		if got := Executable(command); strings.ContainsAny(got, "= \t\n;&|<>()") {
			t.Fatalf("Executable(%q) = %q", command, got)
		}
		quoted := "NAME='" + strings.ReplaceAll(command, "'", "") + "' tool"
		if got := Executable(quoted); got != "tool" {
			t.Fatalf("Executable(%q) = %q, want tool", quoted, got)
		}
	})
}
