package shellpolicy

import (
	"reflect"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	sixteen := strings.TrimSuffix(strings.Repeat("a && ", 16), " && ")
	seventeen := strings.TrimSuffix(strings.Repeat("a && ", 17), " && ")
	tests := []struct {
		name    string
		command string
		want    [][]string
		ok      bool
	}{
		{"simple", "git status --short", [][]string{{"git", "status", "--short"}}, true},
		{"double quoted word", `git commit -m "hello world"`, [][]string{{"git", "commit", "-m", "hello world"}}, true},
		{"escaped space", `printf '%s' a\ b`, [][]string{{"printf", "%s", "a b"}}, true},

		{"and", "cd x && go test", [][]string{{"cd", "x"}, {"go", "test"}}, true},
		{"or", "a || b", [][]string{{"a"}, {"b"}}, true},
		{"semicolon", "a; b", [][]string{{"a"}, {"b"}}, true},
		{"pipe", "cat f | head", [][]string{{"cat", "f"}, {"head"}}, true},
		{"operators without spaces", "a&&b||c;d|e", [][]string{{"a"}, {"b"}, {"c"}, {"d"}, {"e"}}, true},
		{"mixed", "a && b | c ; d", [][]string{{"a"}, {"b"}, {"c"}, {"d"}}, true},
		{"single-quoted operators stay literal", `echo 'a && b | c; d'`, [][]string{{"echo", "a && b | c; d"}}, true},
		{"double-quoted operators stay literal", `echo "a || b"`, [][]string{{"echo", "a || b"}}, true},
		{"escaped operator stays literal", `echo a\;b`, [][]string{{"echo", "a;b"}}, true},
		{"quoted redirect text stays literal", `echo "2>&1"`, [][]string{{"echo", "2>&1"}}, true},
		{"quoted slash dev null is a plain word", `echo '>/dev/null'`, [][]string{{"echo", ">/dev/null"}}, true},

		{"2>&1 separate", "go build ./... 2>&1", [][]string{{"go", "build", "./..."}}, true},
		{"2>&1 then pipe", "go build ./... 2>&1 | head -30", [][]string{{"go", "build", "./..."}, {"head", "-30"}}, true},
		{">/dev/null attached", "cmd >/dev/null", [][]string{{"cmd"}}, true},
		{"> /dev/null separate", "cmd > /dev/null", [][]string{{"cmd"}}, true},
		{"1>/dev/null attached", "cmd 1>/dev/null", [][]string{{"cmd"}}, true},
		{"1> /dev/null separate", "cmd 1> /dev/null", [][]string{{"cmd"}}, true},
		{"2>/dev/null attached", "cmd 2>/dev/null", [][]string{{"cmd"}}, true},
		{"2> /dev/null separate", "cmd 2> /dev/null", [][]string{{"cmd"}}, true},
		{"redirect before operator", "a 2>/dev/null && b", [][]string{{"a"}, {"b"}}, true},
		{"redirect then operator without spaces", "a 2>&1|b", [][]string{{"a"}, {"b"}}, true},
		{"redirect mid-argv", "cmd 2>&1 arg", [][]string{{"cmd", "arg"}}, true},

		{"backslash before a plain character stays literal", `grep -n "ruff\|mypy"`, [][]string{{"grep", "-n", `ruff\|mypy`}}, true},
		{"backslash before a dot stays literal", `rg "operation\b" "tool\."`, [][]string{{"rg", `operation\b`, `tool\.`}}, true},
		{"escaped double quote", `echo "name=\""`, [][]string{{"echo", `name="`}}, true},
		{"escaped dollar is literal", `echo "\$(id) \$HOME"`, [][]string{{"echo", "$(id) $HOME"}}, true},
		{"escaped backtick is literal", "echo \"\\`id\\`\"", [][]string{{"echo", "`id`"}}, true},
		{"escaped backslash", `echo "a\\b"`, [][]string{{"echo", `a\b`}}, true},
		{"glob characters in double quotes stay literal", `rg -g "*.py" "a?[b]"`, [][]string{{"rg", "-g", "*.py", "a?[b]"}}, true},

		{"newline separates stages", "git status\nwhoami", [][]string{{"git", "status"}, {"whoami"}}, true},
		{"trailing newline", "git status\n", [][]string{{"git", "status"}}, true},
		{"blank lines", "\n\ngit status\n\nwhoami\n", [][]string{{"git", "status"}, {"whoami"}}, true},
		{"newline after && continues", "a &&\nb", [][]string{{"a"}, {"b"}}, true},
		{"newline after pipe continues", "a |\n  b", [][]string{{"a"}, {"b"}}, true},
		{"sixteen lines", strings.Repeat("a\n", 16), nil, true},
		{"trailing comment", "ls # hi", [][]string{{"ls"}}, true},
		{"comment hides operators", "ls # && rm -rf /", [][]string{{"ls"}}, true},
		{"comment lines", "# build\ngo build\n# test\ngo test # all", [][]string{{"go", "build"}, {"go", "test"}}, true},
		{"comment after an operator", "a && # why\nb", [][]string{{"a"}, {"b"}}, true},
		{"quoted hash stays literal", `echo '# not' "# a comment"`, [][]string{{"echo", "# not", "# a comment"}}, true},
		{"escaped hash stays literal", `echo \#x`, [][]string{{"echo", "#x"}}, true},

		{"stage cap 16 ok", sixteen, nil, true},
		{"stage cap 17 rejected", seventeen, nil, false},

		{"command substitution", "echo $(id)", nil, false},
		{"parameter expansion", "echo $HOME", nil, false},
		{"braced expansion", "echo ${HOME}", nil, false},
		{"expansion in double quotes", `echo "${HOME}"`, nil, false},
		{"backtick", "echo `id`", nil, false},
		{"backtick in double quotes", "echo \"`id`\"", nil, false},
		{"backslash-newline in double quotes", "echo \"a\\\nb\"", nil, false},
		{"escaped dollar then expansion", `echo "\$$HOME"`, nil, false},
		{"unterminated after backslash", `echo "a\"`, nil, false},
		{"redirect to file", "echo hi > out", nil, false},
		{"redirect to file attached", "echo hi >out", nil, false},
		{"append redirect", "echo hi >> out", nil, false},
		{"input redirect", "cat < in", nil, false},
		{"heredoc", "cat << EOF", nil, false},
		{"herestring", "cat <<< x", nil, false},
		{"stderr to file", "cmd 2>err", nil, false},
		{"2>&2", "cmd 2>&2", nil, false},
		{"1>&2", "cmd 1>&2", nil, false},
		{"&> combined", "cmd &>/dev/null", nil, false},
		{"/dev/nullx", "cmd >/dev/nullx", nil, false},
		{"/dev/null path traversal", "cmd >/dev/null/../x", nil, false},
		{"dev null prefixed word", "cmd >/dev/null.txt", nil, false},
		{"redirect with no target", "cmd >", nil, false},
		{"subshell", "(cd x && ls)", nil, false},
		{"brace group", "{ ls; }", nil, false},
		{"lone ampersand background", "sleep 1 &", nil, false},
		{"background then command", "sleep 1 & ls", nil, false},
		{"glob star", "ls *.go", nil, false},
		{"glob question", "ls a?.go", nil, false},
		{"glob bracket", "ls [ab]", nil, false},
		{"tilde", "ls ~", nil, false},
		{"history bang", "echo !!", nil, false},
		{"hash inside a word", "echo a#b", nil, false},
		{"comment only", "# hi", nil, false},
		{"comment with a control character", "ls # a\rb", nil, false},
		{"newlines only", "\n\n", nil, false},
		{"operator before final newline", "a &&\n", nil, false},
		{"semicolon before final newline", "a;\n", nil, false},
		{"operator after newline", "a\n&& b", nil, false},
		{"crlf", "a\r\nb", nil, false},
		{"redirect-only line", "a\n2>&1", nil, false},
		{"seventeen lines", strings.Repeat("a\n", 17), nil, false},
		{"carriage return", "git status\rwhoami", nil, false},
		{"tab is a control character", "a\t&&\tb", nil, false},
		{"nul byte", "git\x00status", nil, false},
		{"escaped newline", "echo a\\\nb", nil, false},
		{"invalid utf8", "echo \xff", nil, false},

		{"leading operator", "&& a", nil, false},
		{"trailing &&", "a &&", nil, false},
		{"trailing semicolon", "a;", nil, false},
		{"trailing pipe", "a |", nil, false},
		{"double operator", "a && && b", nil, false},
		{"double semicolon", "a;; b", nil, false},
		{"mixed double operator", "a ; | b", nil, false},
		{"redirect only stage", "a && 2>&1", nil, false},
		{"empty", "", nil, false},
		{"whitespace only", "  \t", nil, false},
		{"unterminated quote", "echo 'unterminated", nil, false},
		{"unterminated escape", `echo a\`, nil, false},
		{"over 4096 bytes", "echo " + strings.Repeat("a", 4092), nil, false},
		{"exactly 4096 bytes", "echo " + strings.Repeat("a", 4091), [][]string{{"echo", strings.Repeat("a", 4091)}}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Parse(tt.command)
			if ok != tt.ok {
				t.Fatalf("Parse(%q) ok=%v; want %v (stages %#v)", tt.command, ok, tt.ok, got)
			}
			if tt.want == nil {
				if tt.ok && len(got) == 0 {
					t.Fatalf("Parse(%q) returned no stages", tt.command)
				}
				if !tt.ok && got != nil {
					t.Fatalf("Parse(%q) returned stages %#v with ok=false", tt.command, got)
				}
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("Parse(%q) = %#v; want %#v", tt.command, got, tt.want)
			}
		})
	}
}

func TestParseWithDiagnosticReturnsBoundedCategories(t *testing.T) {
	tests := []struct {
		input string
		want  DiagnosticCode
	}{
		{"echo $HOME", DiagnosticParameterExpansion},
		{"$(id)", DiagnosticCommandSubstitution},
		{"echo `id`", DiagnosticBacktickSubstitution},
		{"echo hi > file", DiagnosticUnsupportedRedirection},
		{"(echo hi)", DiagnosticUnsupportedGrouping},
		{"echo *.go", DiagnosticUnsupportedGlob},
		{"sleep 1 &", DiagnosticUnsupportedBackground},
		{"echo ~", DiagnosticUnsupportedTildeExpansion},
		{"echo !!", DiagnosticUnsupportedHistoryExpansion},
		{"echo a#b", DiagnosticUnsupportedShellComment},
		{"echo 'unfinished", DiagnosticMalformedQuoting},
		{"echo a\rb", DiagnosticControlCharacter},
		{"a &&", DiagnosticInvalidCommandStructure},
		{"", DiagnosticInvalidInput},
		{"echo " + strings.Repeat("a", MaxCommandBytes), DiagnosticInputTooLarge},
	}
	for _, tc := range tests {
		t.Run(string(tc.want), func(t *testing.T) {
			stages, got := ParseWithDiagnostic(tc.input)
			if got != tc.want || stages != nil {
				t.Fatalf("ParseWithDiagnostic(input) = %#v, %q; want nil, %q", stages, got, tc.want)
			}
			if tc.input != "" && strings.Contains(string(got), tc.input) {
				t.Fatalf("diagnostic echoed input: %q", got)
			}
		})
	}
	if stages, got := ParseWithDiagnostic("git status && whoami"); got != "" || len(stages) != 2 {
		t.Fatalf("supported command = %#v, %q; want two stages and no diagnostic", stages, got)
	}
}

func TestParseRejectsControlCharactersInsideQuotes(t *testing.T) {
	for _, command := range []string{"echo 'a\nb'", "echo \"a\nb\"", "echo 'a\x00b'", "echo \"a\rb\""} {
		if got, ok := Parse(command); ok {
			t.Fatalf("Parse(%q) = %#v, true; want rejected", command, got)
		}
	}
}

// ParseWithStage names the 1-based stage a refused construct is in, so a deny
// can say which part of a joined line failed without echoing any of it.
func TestParseWithStageNamesTheFailingStage(t *testing.T) {
	tests := []struct {
		name    string
		command string
		code    DiagnosticCode
		stage   int
	}{
		{"first stage", "ls *.go", DiagnosticUnsupportedGlob, 1},
		{"second stage", "git status && ls *.go", DiagnosticUnsupportedGlob, 2},
		{"third line", "a\nb\necho $HOME", DiagnosticParameterExpansion, 3},
		{"after a comment line", "# x\na | b > out", DiagnosticUnsupportedRedirection, 2},
		{"missing stage after an operator", "a && b &&", DiagnosticInvalidCommandStructure, 3},
		{"whole input refused", "", DiagnosticInvalidInput, 0},
		{"accepted", "a && b", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, code, stage := ParseWithStage(tc.command)
			if code != tc.code || stage != tc.stage {
				t.Fatalf("ParseWithStage = %q, stage %d; want %q, stage %d", code, stage, tc.code, tc.stage)
			}
		})
	}
}
