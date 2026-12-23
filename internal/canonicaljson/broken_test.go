package canonicaljson

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestBrokenRulesAreCaught breaks one rule at a time in a copy of
// canonicaljson.go and runs this package's other tests against the copy. They
// must fail. The file itself is not touched.
func TestBrokenRulesAreCaught(t *testing.T) {
	if testing.Short() {
		t.Skip("compiles the package once for each rule")
	}
	source, err := os.ReadFile("canonicaljson.go")
	if err != nil {
		t.Fatal(err)
	}
	path, err := filepath.Abs("canonicaljson.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []struct{ name, from, to string }{
		{"nothing broken", "", ""},
		{"numbers are exact", `return layout(negative, strings.TrimRight(digits, "0"), point)`,
			`digits = strings.TrimRight(digits[:min(len(digits), 17)], "0"); return layout(negative, digits, point)`},
		{"one spelling for equal numbers", `strings.TrimRight(digits, "0"), point)`, `digits, point)`},
		{"negative zero is zero", `return []byte("0")`, `if negative { return []byte("-0") }; return []byte("0")`},
		{"plain digits from 1e-6", `big.NewInt(-6)`, `big.NewInt(-7)`},
		{"plain digits below 1e21", `big.NewInt(21)`, `big.NewInt(22)`},
		{"plus sign on a large exponent", `out = append(out, '+')`, ``},
		{"exponent limit is 100 digits", `maxExponentDigits = 100`, `maxExponentDigits = 101`},
		{"exponent limit is not lower", `maxExponentDigits = 100`, `maxExponentDigits = 99`},
		{"leading zeros do not count", `strings.TrimLeft(exponent, "+0")`, `strings.TrimLeft(exponent, "+")`},
		{"over the limit is as sent, not refused", "if r.exponentTooLong {\n\t\treturn raw, nil", "if r.exponentTooLong {\n\t\treturn nil, ErrInvalid"},
		{"over the limit, all of it is as sent", `r.exponentTooLong = true`, `return []byte(text)`},
		{"bytes that are not UTF-8 are as sent", `if !utf8.Valid(raw) {`, `raw = []byte(strings.ToValidUTF8(string(raw), "\ufffd")); if !utf8.Valid(raw) {`},
		{"unpaired surrogates are kept", `escape(0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F))`, `escape(utf8.RuneError)`},
		{"surrogates are in lower case", `"0123456789abcdef"`, `"0123456789ABCDEF"`},
		{"a low surrogate needs a high one", `if low := r.hex(); isLow(low) {`, `if low := r.hex(); isLow(low) || isHigh(low) {`},
		{"html characters are escaped", `"<>&\u2028\u2029"`, `"\u2028\u2029"`},
		{"line separators are escaped", `"<>&\u2028\u2029"`, `"<>&"`},
		{"short escapes are used", "strings.ContainsRune(\"\\b\\f\\n\\r\\t\", c):", "strings.ContainsRune(\"\\n\\r\\t\", c):"},
		{"keys are sorted", `strings.Compare(a.key, b.key)`, `0`},
		{"keys are sorted by code point", `strings.Compare(a.key, b.key)`,
			`slices.Compare(utf16.Encode([]rune(a.key)), utf16.Encode([]rune(b.key)))`},
		{"the last equal key counts", `if i+1 < len(v.members) && v.members[i+1].key == m.key {`, `if i > 0 && len(last) > 0 && last[len(last)-1].key == m.key {`},
		{"equal keys are dropped", `v.members[i+1].key == m.key {`, `false {`},
		{"only JSON is accepted", `if !json.Valid(raw) {`, `if !json.Valid(raw) && len(raw) < 2 {`},
	} {
		t.Run(rule.name, func(t *testing.T) {
			t.Parallel()
			if rule.from != "" && strings.Count(string(source), rule.from) != 1 {
				t.Fatalf("canonicaljson.go does not have this once: %s", rule.from)
			}
			broken := string(source)
			if rule.from != "" {
				broken = strings.Replace(broken, rule.from, rule.to, 1)
			}
			if strings.Contains(rule.to, "utf16.") {
				broken = strings.Replace(broken, "\t\"unicode/utf8\"\n", "\t\"unicode/utf16\"\n\t\"unicode/utf8\"\n", 1)
			}
			dir := t.TempDir()
			copied := filepath.Join(dir, "canonicaljson.go")
			overlay := filepath.Join(dir, "overlay.json")
			names, err := json.Marshal(map[string]map[string]string{"Replace": {path: copied}})
			if err != nil {
				t.Fatal(err)
			}
			for name, content := range map[string][]byte{copied: []byte(broken), overlay: names} {
				if err := os.WriteFile(name, content, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			out, err := exec.Command("go", "test", "-short", "-vet=off", "-count=1", "-overlay", overlay, ".").CombinedOutput()
			if strings.Contains(string(out), "[build failed]") || strings.Contains(string(out), "[setup failed]") {
				t.Fatalf("the copy does not compile:\n%s", out)
			}
			if caught := err != nil; caught != (rule.from != "") {
				t.Errorf("tests failed = %v:\n%.600s", caught, out)
			} else if caught {
				t.Logf("%.300s", strings.Join(strings.Fields(string(out)), " "))
			}
		})
	}
}
