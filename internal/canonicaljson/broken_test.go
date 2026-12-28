package canonicaljson

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A broken rule can loop for ever and append to its output all the while. Each
// run ends at these limits. That counts as caught only for the rule that is
// known to loop: a run that was merely slow has shown nothing.
const (
	brokenRunTime   = 20 * time.Second
	brokenRunMemory = 1 << 30
	brokenRunEnv    = "KEI_TEST_BROKEN_RULE"
	overMemory      = "stopped: over the memory limit"
	loopingRule     = "copying goes on after a sorted object"
)

func TestMain(m *testing.M) {
	if os.Getenv(brokenRunEnv) != "" {
		go stopAt(brokenRunMemory)
	}
	os.Exit(m.Run())
}

// stopAt ends the process when it has taken more than limit bytes.
func stopAt(limit uint64) {
	for {
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		if stats.Sys > limit {
			fmt.Printf("%s, %d MiB\n", overMemory, stats.Sys>>20)
			os.Exit(1)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestBrokenRulesAreCaught breaks one rule at a time in a copy of
// canonicaljson.go and runs this package's other tests against the copy. They
// must fail. The file itself is not touched. At most two copies run at a time.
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
	slots := make(chan struct{}, 2)
	for _, rule := range []struct{ name, from, to string }{
		{"nothing broken", "", ""},
		{"numbers are exact", `return layout(out, negative, strings.TrimRight(digits, "0"), point)`,
			`digits = strings.TrimRight(digits[:min(len(digits), 17)], "0"); return layout(out, negative, digits, point)`},
		{"one spelling for equal numbers", `strings.TrimRight(digits, "0"), point)`, `digits, point)`},
		{"negative zero is zero", `return append(out, '0')`, `if negative { return append(out, "-0"...) }; return append(out, '0')`},
		{"plain digits from 1e-6", `big.NewInt(-6)`, `big.NewInt(-7)`},
		{"plain digits below 1e21", `big.NewInt(21)`, `big.NewInt(22)`},
		{"plus sign on a large exponent", `out = append(out, '+')`, ``},
		{"exponent limit is 100 digits", `maxExponentDigits = 100`, `maxExponentDigits = 101`},
		{"exponent limit is not lower", `maxExponentDigits = 100`, `maxExponentDigits = 99`},
		{"leading zeros do not count", `strings.TrimLeft(exponent, "+0")`, `strings.TrimLeft(exponent, "+")`},
		{"over the limit is as sent, not refused", `maxExponentDigits {
				return asSent(raw)`, `maxExponentDigits {
				return nil, ErrInvalid`},
		{"over the limit, all of it is as sent", `len(exponent) > maxExponentDigits {`, `len(exponent) > len(in) {`},
		{"bytes that are not UTF-8 are as sent", `if !utf8.Valid(raw) {`, `raw = []byte(strings.ToValidUTF8(string(raw), "\ufffd")); if !utf8.Valid(raw) {`},
		{"unpaired surrogates are kept", `escape(0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F))`, `escape(utf8.RuneError)`},
		{"surrogates are in lower case", `"0123456789abcdef"`, `"0123456789ABCDEF"`},
		{"a low surrogate needs a high one", `utf16.DecodeRune(unit, codeUnit(in[2:]))`, `utf16.DecodeRune(unit, 0xDC00|codeUnit(in[2:])&0x3FF)`},
		{"html characters are escaped", `"<>&\u2028\u2029"`, `"\u2028\u2029"`},
		{"line separators are escaped", `"<>&\u2028\u2029"`, `"<>&"`},
		{"short escapes are used", "strings.ContainsRune(\"\\b\\f\\n\\r\\t\", c):", "strings.ContainsRune(\"\\n\\r\\t\", c):"},
		{"keys are sorted", `!inOrder(members) {`, `len(members) < 0 {`},
		{"objects out of order are sorted", `strings.Compare(a.key, b.key)`, `0`},
		{"keys are sorted by code point", `strings.Compare(a.key, b.key)`,
			`slices.Compare(utf16.Encode([]rune(a.key)), utf16.Encode([]rune(b.key)))`},
		{"the last equal key counts", `a.start-b.start`, `b.start-a.start`},
		{"equal keys are dropped", `members[i+1].key == m.key {`, `false {`},
		{"equal keys in a row are found", `members[i-1].key >= members[i].key`, `members[i-1].key > members[i].key`},
		{"objects in unsorted objects are found", `return a.start - b.start`, `return 0`},
		{loopingRule, `start = o.end`, `start = o.start`},
		{"nothing follows the value", `err != io.EOF {`, `err != io.EOF && n > 1 {`},
		{"what is as sent is JSON too", `if !json.Valid(raw) {`, `if !json.Valid(raw) && len(raw) < 2 {`},
		{"equal keys are accepted", `jsontext.AllowDuplicateNames(true)`, `jsontext.AllowDuplicateNames(false)`},
		{"unpaired surrogates are accepted", `jsontext.AllowInvalidUTF8(true)`, `jsontext.AllowInvalidUTF8(false)`},
	} {
		t.Run(rule.name, func(t *testing.T) {
			t.Parallel()
			slots <- struct{}{}
			defer func() { <-slots }()
			if rule.from != "" && strings.Count(string(source), rule.from) != 1 {
				t.Fatalf("canonicaljson.go does not have this once: %s", rule.from)
			}
			broken := string(source)
			if rule.from != "" {
				broken = strings.Replace(broken, rule.from, rule.to, 1)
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
			// The test binary is started here and not by "go test", so that
			// stopping it leaves no process behind.
			binary := filepath.Join(dir, "broken.test")
			if out, err := exec.Command("go", "test", "-c", "-vet=off", "-overlay", overlay, "-o", binary, ".").CombinedOutput(); err != nil {
				t.Fatalf("the copy does not compile: %v\n%s", err, out)
			}
			ctx, cancel := context.WithTimeout(context.Background(), brokenRunTime+5*time.Second)
			defer cancel()
			run := exec.CommandContext(ctx, binary, "-test.short", "-test.timeout="+brokenRunTime.String())
			run.Env = append(os.Environ(), brokenRunEnv+"=1")
			out, err := run.CombinedOutput()
			stopped := ctx.Err() != nil || strings.Contains(string(out), "test timed out") || strings.Contains(string(out), overMemory)
			if loops := rule.name == loopingRule; stopped && !loops {
				t.Fatalf("stopped by the limit, no result:\n%.600s", out)
			}
			if caught := err != nil; caught != (rule.from != "") {
				t.Errorf("tests failed = %v:\n%.600s", caught, out)
			} else if caught {
				t.Logf("%.300s", strings.Join(strings.Fields(string(out)), " "))
			}
		})
	}
}
