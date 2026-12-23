package hooks

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"math/big"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
)

// Property: under one digest key, equal arguments have one args_digest and
// different arguments have different ones.
//
// "Equal" is decided here by argValue, a second reading of the JSON that does
// not share the production decoder: numbers are exact rationals and strings
// are kept unit by unit. Key order, white space, string escapes and the
// spelling of a number (1, 1.0, 10e-1) do not make arguments different.
//
// The cases production is known to get wrong are in knownDigestGaps. The fuzz
// targets step over those classes only, and TestKnownDigestGaps fails when one
// of them is fixed, so that the exception is removed with it.

// argValue is one JSON value. num is set for a number, fields for an object,
// items for an array; text is a string's exact content or a literal's name.
type argValue struct {
	kind   byte // 'n' number, 's' string, 'o' object, 'a' array, 'l' literal
	text   string
	num    *big.Rat
	fields map[string]argValue
	items  []argValue
}

// argTraits are the features of a document that a known gap is about.
type argTraits struct {
	duplicateKey bool // an object names one key twice
	badUnicode   bool // a string is not valid Unicode
	negativeZero bool
	overflow     bool // a number has no finite float64
	hugeExponent bool // too large to compare exactly; never a finding
}

// argParser reads a document that json.Valid already accepted.
type argParser struct {
	in     []byte
	pos    int
	traits argTraits
}

func parseArgs(raw []byte) (argValue, argTraits) {
	p := &argParser{in: raw}
	v := p.value()
	return v, p.traits
}

func (p *argParser) space() {
	for p.pos < len(p.in) && strings.IndexByte(" \t\r\n", p.in[p.pos]) >= 0 {
		p.pos++
	}
}

// next skips white space and reports whether c follows, consuming it.
func (p *argParser) next(c byte) bool {
	p.space()
	if p.in[p.pos] != c {
		return false
	}
	p.pos++
	return true
}

func (p *argParser) value() argValue {
	p.space()
	switch c := p.in[p.pos]; c {
	case '{':
		p.pos++
		v := argValue{kind: 'o', fields: map[string]argValue{}}
		for !p.next('}') {
			p.next(',')
			p.space()
			key := p.str()
			p.next(':')
			if _, ok := v.fields[key]; ok {
				p.traits.duplicateKey = true
			}
			v.fields[key] = p.value()
		}
		return v
	case '[':
		p.pos++
		v := argValue{kind: 'a'}
		for !p.next(']') {
			p.next(',')
			v.items = append(v.items, p.value())
		}
		return v
	case '"':
		return argValue{kind: 's', text: p.str()}
	case 't', 'f', 'n':
		n := map[byte]int{'t': 4, 'f': 5, 'n': 4}[c]
		v := argValue{kind: 'l', text: string(p.in[p.pos : p.pos+n])}
		p.pos += n
		return v
	default:
		return p.number()
	}
}

func (p *argParser) number() argValue {
	start := p.pos
	for p.pos < len(p.in) && strings.IndexByte("+-.eE0123456789", p.in[p.pos]) >= 0 {
		p.pos++
	}
	text := string(p.in[start:p.pos])
	f, err := strconv.ParseFloat(text, 64)
	if err != nil {
		p.traits.overflow = true
	}
	if f == 0 && strings.HasPrefix(text, "-") {
		p.traits.negativeZero = true
	}
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		if exp, err := strconv.Atoi(text[i+1:]); err != nil || exp > 1000 || exp < -1000 {
			p.traits.hugeExponent = true
			return argValue{kind: 'n', num: new(big.Rat)}
		}
	}
	num, ok := new(big.Rat).SetString(text)
	if !ok {
		panic("number not read: " + text)
	}
	return argValue{kind: 'n', num: num}
}

// str reads a string. A lone surrogate is kept as its own three bytes, and a
// byte that is not UTF-8 as itself, so no two strings are folded into one.
func (p *argParser) str() string {
	p.pos++ // opening quote
	var out []byte
	for {
		c := p.in[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out)
		case c != '\\':
			r, n := utf8.DecodeRune(p.in[p.pos:])
			if r == utf8.RuneError && n == 1 {
				p.traits.badUnicode = true
			}
			out = append(out, p.in[p.pos:p.pos+n]...)
			p.pos += n
		case p.in[p.pos+1] != 'u':
			out = append(out, map[byte]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}[p.in[p.pos+1]])
			p.pos += 2
		default:
			hi := p.unit()
			if hi < 0xD800 || hi > 0xDFFF {
				out = utf8.AppendRune(out, rune(hi))
				continue
			}
			if hi < 0xDC00 && bytes.HasPrefix(p.in[p.pos:], []byte(`\u`)) {
				back := p.pos
				if lo := p.unit(); lo >= 0xDC00 && lo <= 0xDFFF {
					out = utf8.AppendRune(out, rune(0x10000+(hi-0xD800)<<10+(lo-0xDC00)))
					continue
				}
				p.pos = back
			}
			p.traits.badUnicode = true
			out = append(out, byte(0xE0|hi>>12), byte(0x80|hi>>6&0x3F), byte(0x80|hi&0x3F))
		}
	}
}

// unit reads one \uXXXX escape.
func (p *argParser) unit() int {
	n, err := strconv.ParseUint(string(p.in[p.pos+2:p.pos+6]), 16, 32)
	if err != nil {
		panic(err)
	}
	p.pos += 6
	return int(n)
}

// equalArgs compares two values, with sameNumber deciding for numbers.
func equalArgs(a, b argValue, sameNumber func(x, y *big.Rat) bool) bool {
	if a.kind != b.kind {
		return false
	}
	same := func(x, y argValue) bool { return equalArgs(x, y, sameNumber) }
	switch a.kind {
	case 'n':
		return sameNumber(a.num, b.num)
	case 'o':
		return maps.EqualFunc(a.fields, b.fields, same)
	case 'a':
		return slices.EqualFunc(a.items, b.items, same)
	default:
		return a.text == b.text
	}
}

func exactly(x, y *big.Rat) bool { return x.Cmp(y) == 0 }

// afterRounding is number equality once both are rounded to float64.
func afterRounding(x, y *big.Rat) bool {
	fx, _ := x.Float64()
	fy, _ := y.Float64()
	return fx == fy
}

// respell writes v again with random key order, white space, number spelling
// and string escapes. The result means the same.
func respell(r *rand.Rand, v argValue) string {
	space := func() string { return []string{"", "", " ", "\n", "\t ", "\r\n"}[r.IntN(6)] }
	var out strings.Builder
	switch v.kind {
	case 'n':
		out.WriteString(respellNumber(r, v.num))
	case 's':
		out.WriteString(respellString(r, v.text))
	case 'l':
		out.WriteString(v.text)
	case 'a':
		out.WriteString("[" + space())
		for i, item := range v.items {
			if i > 0 {
				out.WriteString("," + space())
			}
			out.WriteString(respell(r, item) + space())
		}
		out.WriteString("]")
	case 'o':
		keys := slices.Sorted(maps.Keys(v.fields))
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		out.WriteString("{" + space())
		for i, key := range keys {
			if i > 0 {
				out.WriteString("," + space())
			}
			out.WriteString(respellString(r, key) + space() + ":" + space() + respell(r, v.fields[key]) + space())
		}
		out.WriteString("}")
	}
	return out.String()
}

// respellNumber writes the exact value in one of several forms. Every JSON
// number is a finite decimal, so its digits can be written out in full.
func respellNumber(r *rand.Rand, n *big.Rat) string {
	places, _ := n.FloatPrec()
	plain := n.FloatString(places)
	switch r.IntN(4) {
	case 0:
		return plain
	case 1: // trailing zeros
		if !strings.Contains(plain, ".") {
			plain += "."
		}
		return plain + strings.Repeat("0", 1+r.IntN(3))
	default: // the same digits scaled by a power of ten
		shift := r.IntN(9) - 4
		pow := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(max(shift, -shift))), nil))
		if shift < 0 {
			pow.Inv(pow)
		}
		scaled := new(big.Rat).Quo(n, pow)
		places, _ := scaled.FloatPrec()
		return scaled.FloatString(places) + []string{"e", "E"}[r.IntN(2)] + strconv.Itoa(shift)
	}
}

func respellString(r *rand.Rand, s string) string {
	var out strings.Builder
	out.WriteByte('"')
	for _, c := range s {
		switch {
		case c > 0xFFFF && r.IntN(2) == 0:
			fmt.Fprintf(&out, `\u%04x\u%04X`, 0xD800+(c-0x10000)>>10, 0xDC00+(c-0x10000)&0x3FF)
		case c < 0x20 || c == '"' || c == '\\' || c <= 0xFFFF && r.IntN(4) == 0:
			fmt.Fprintf(&out, `\u%04x`, c)
		default:
			out.WriteRune(c)
		}
	}
	out.WriteByte('"')
	return out.String()
}

// digestFunc is the digest of one raw tool_input; ok is false when the
// arguments are refused.
type digestFunc func(raw []byte) (digest string, ok bool)

// productionDigest is what a hook does: CanonicalJSON, then the provider's
// digest under a fetched key. The key is made up.
func productionDigest(tb testing.TB) digestFunc {
	tb.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"digest_key":    base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)),
			"digest_key_id": "digest-key-test", "expires_at": time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		})
	}))
	tb.Cleanup(server.Close)
	provider := auditcrypto.NewProvider(server.URL, "test-token")
	if digest, keyID := provider.Digest([]byte(`{}`)); !strings.HasPrefix(digest, "hmac-sha256:") || keyID != "digest-key-test" {
		tb.Fatalf("digest %q under key %q, want a keyed digest", digest, keyID)
	}
	return func(raw []byte) (string, bool) {
		canonical := CanonicalJSON(raw)
		if canonical == nil {
			return "", false
		}
		digest, _ := provider.Digest(canonical)
		return digest, true
	}
}

// checkRespelled is the first half of the property: raw and a respelling of it
// have one digest. It returns "" when that holds or raw is out of scope.
func checkRespelled(digest digestFunc, raw []byte, seed uint64) string {
	if len(raw) > 4096 || !json.Valid(raw) {
		return ""
	}
	v, traits := parseArgs(raw)
	if traits.duplicateKey || traits.badUnicode || traits.negativeZero || traits.overflow || traits.hugeExponent {
		return ""
	}
	again := []byte(respell(rand.New(rand.NewPCG(seed, 0)), v))
	if w, _ := parseArgs(again); !json.Valid(again) || !equalArgs(v, w, exactly) {
		return fmt.Sprintf("test bug: respelled %q as %q", raw, again)
	}
	first, ok1 := digest(raw)
	second, ok2 := digest(again)
	if !ok1 || !ok2 || first != second {
		return fmt.Sprintf("equal arguments, two digests:\n %q -> %s (accepted %v)\n %q -> %s (accepted %v)", raw, first, ok1, again, second, ok2)
	}
	return ""
}

// checkPair is both halves for two documents: one digest if and only if they
// are equal.
func checkPair(digest digestFunc, a, b []byte) string {
	if len(a) > 4096 || len(b) > 4096 || !json.Valid(a) || !json.Valid(b) {
		return ""
	}
	va, ta := parseArgs(a)
	vb, tb := parseArgs(b)
	for _, traits := range []argTraits{ta, tb} {
		if traits.duplicateKey || traits.badUnicode || traits.negativeZero || traits.overflow || traits.hugeExponent {
			return ""
		}
	}
	equal := equalArgs(va, vb, exactly)
	if !equal && equalArgs(va, vb, afterRounding) {
		return "" // known gap: numbers beyond float64 precision
	}
	da, ok1 := digest(a)
	db, ok2 := digest(b)
	if !ok1 || !ok2 {
		return fmt.Sprintf("valid arguments refused: %q (%v), %q (%v)", a, ok1, b, ok2)
	}
	if (da == db) != equal {
		return fmt.Sprintf("equal arguments = %v, equal digests = %v:\n %q -> %s\n %q -> %s", equal, da == db, a, da, b, db)
	}
	return ""
}

// digestSeeds are documents whose parts exercise each spelling rule. The
// committed corpus under testdata/fuzz adds the pairs of near misses.
var digestSeeds = []string{
	`{}`, `[]`, `null`, `""`, `0`, `{"":0}`,
	`{"command":"ls -la && echo \"<done>\"","timeout":120000}`,
	`{"b":[1,2.50,{"y":true,"x":null}],"a":{"d":-0.001,"c":1e3}}`,
	`{"text":"caf\u00e9 \ud83d\ude00 \u2028 \u0000 \/ \\","key \n":"tab\t"}`,
	`{"id":9007199254740991,"small":1e-300,"large":1e300}`,
	`[[[[]]],{"a":{"a":{"a":{}}}},"1",1,true,"true","null"]`,
}

var digestPairs = [][2]string{
	{`{"a":1,"b":2}`, `{"b":2,"a":1}`},
	{`{"a":1,"b":2}`, `{"a":2,"b":1}`},
	{`[1,2]`, `[2,1]`},
	{`{"n":100}`, `{"n":1.0E+2}`},
	{`{"n":1}`, `{"n":"1"}`},
	{`{"n":null}`, `{}`},
	{`{"n":false}`, `{"n":0}`},
	{`{"n":[]}`, `{"n":{}}`},
	{`{"n":0.1}`, `{"n":0.10000000000000002}`},
	{`{"s":"\u0041"}`, `{"s":"A"}`},
	{`{"s":"A"}`, `{"s":"a"}`},
	{`{"s":"a "}`, `{"s":"a"}`},
	{`{"s":"\u00e9"}`, `{"s":"e\u0301"}`},
	{`{"s":"<&>"}`, `{"s":"\u003c\u0026\u003e"}`},
	{`{"s":"\\u0041"}`, `{"s":"\u0041"}`},
	{`{"a":{"b":1}}`, `{"a.b":1}`},
}

// FuzzArgsDigestIgnoresSpelling: one digest for every spelling of arguments.
func FuzzArgsDigestIgnoresSpelling(f *testing.F) {
	digest := productionDigest(f)
	for i, s := range digestSeeds {
		f.Add([]byte(s), uint64(i))
	}
	f.Fuzz(func(t *testing.T, raw []byte, seed uint64) {
		if problem := checkRespelled(digest, raw, seed); problem != "" {
			t.Fatal(problem)
		}
	})
}

// FuzzArgsDigestSeparatesArguments: one digest only for equal arguments.
func FuzzArgsDigestSeparatesArguments(f *testing.F) {
	digest := productionDigest(f)
	for _, p := range digestPairs {
		f.Add([]byte(p[0]), []byte(p[1]))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if problem := checkPair(digest, a, b); problem != "" {
			t.Fatal(problem)
		}
	})
}

// TestHookRecordsShareTheDigest runs whole hook reports, so the property holds
// for the args_digest field and not only for the two functions behind it.
func TestHookRecordsShareTheDigest(t *testing.T) {
	digestOf := func(kind, args string) string {
		t.Helper()
		var record struct {
			ArgsDigest string `json:"args_digest"`
		}
		cfg := Config{RuntimeStateDir: t.TempDir(), AppendAudit: func(b []byte) error { return json.Unmarshal(b, &record) }}
		in := `{"session_id":"s","tool_use_id":"u","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":` + args + `}`
		if code := Run([]string{kind}, strings.NewReader(in), new(bytes.Buffer), new(bytes.Buffer), cfg); code != 0 || record.ArgsDigest == "" {
			t.Fatalf("%s hook for %s: exit %d, digest %q", kind, args, code, record.ArgsDigest)
		}
		return record.ArgsDigest
	}
	for _, kind := range []string{"claude", "codex", "opencode", "cursor", "pi"} {
		for _, p := range digestPairs {
			va, _ := parseArgs([]byte(p[0]))
			vb, _ := parseArgs([]byte(p[1]))
			if want, got := equalArgs(va, vb, exactly), digestOf(kind, p[0]) == digestOf(kind, p[1]); got != want {
				t.Errorf("%s: %s and %s share a digest = %v, want %v", kind, p[0], p[1], got, want)
			}
		}
	}
}

// knownDigestGaps are the smallest inputs that break the property today.
var knownDigestGaps = []struct{ name, a, b string }{
	// Different arguments, one digest.
	{"integer beyond 2^53", `9007199254740992`, `9007199254740993`},
	{"decimal beyond float64 precision", `0.1`, `0.10000000000000001`},
	{"lone surrogate", `"\ud800"`, `"\ud801"`},
	{"byte that is not UTF-8", "\"\x80\"", "\"\x81\""},
	// Equal numbers, two digests.
	{"negative zero", `0`, `-0`},
}

// TestKnownDigestGaps pins each gap. A failure here means that one was fixed:
// remove it from knownDigestGaps, and its class from checkRespelled and
// checkPair.
func TestKnownDigestGaps(t *testing.T) {
	digest := productionDigest(t)
	for _, gap := range knownDigestGaps {
		va, _ := parseArgs([]byte(gap.a))
		vb, _ := parseArgs([]byte(gap.b))
		equal := equalArgs(va, vb, exactly)
		da, _ := digest([]byte(gap.a))
		db, _ := digest([]byte(gap.b))
		if (da == db) == equal {
			t.Errorf("%s: %q and %q now have the right digests; remove the exception", gap.name, gap.a, gap.b)
		}
	}
	// A number with no finite float64 has no canonical form, so the call gets
	// no record at all.
	for _, args := range []string{`{"n":1e308}`, `{"n":1e309}`} {
		records := 0
		cfg := Config{RuntimeStateDir: t.TempDir(), AppendAudit: func([]byte) error { records++; return nil }}
		in := `{"session_id":"s","tool_use_id":"u","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":` + args + `}`
		Run([]string{"claude"}, strings.NewReader(in), new(bytes.Buffer), new(bytes.Buffer), cfg)
		if want := map[string]int{`{"n":1e308}`: 1, `{"n":1e309}`: 0}[args]; records != want {
			t.Errorf("%s: %d records, want %d (1 for 1e309 means the gap is fixed; remove it)", args, records, want)
		}
	}
}

// TestDigestChecksCatchBrokenVariants replaces the canonical form with broken
// ones. The seeds alone must catch each.
func TestDigestChecksCatchBrokenVariants(t *testing.T) {
	caught := func(digest digestFunc) string {
		for i, s := range digestSeeds {
			for seed := range uint64(8) {
				if problem := checkRespelled(digest, []byte(s), uint64(i)*100+seed); problem != "" {
					return problem
				}
			}
		}
		for _, p := range digestPairs {
			if problem := checkPair(digest, []byte(p[0]), []byte(p[1])); problem != "" {
				return problem
			}
		}
		return ""
	}
	if problem := caught(productionDigest(t)); problem != "" {
		t.Fatalf("production: %s", problem)
	}
	decoded := func(raw []byte, change func(any) any) (string, bool) {
		var v any
		if json.Unmarshal(raw, &v) != nil {
			return "", false
		}
		out, err := json.Marshal(change(v))
		return string(out), err == nil
	}
	for name, broken := range map[string]digestFunc{
		"raw bytes": func(raw []byte) (string, bool) { return string(raw), true },
		"white space only": func(raw []byte) (string, bool) {
			var b bytes.Buffer
			err := json.Compact(&b, raw)
			return b.String(), err == nil
		},
		"numbers as written": func(raw []byte) (string, bool) { return keepNumbers(raw) },
		"one digest for all": func([]byte) (string, bool) { return "constant", true },
		"numbers rounded": func(raw []byte) (string, bool) {
			return decoded(raw, func(v any) any { return mapScalars(v, roundNumber) })
		},
		"strings in lower case": func(raw []byte) (string, bool) {
			return decoded(raw, func(v any) any { return mapScalars(v, lowerString) })
		},
		"null fields left out": func(raw []byte) (string, bool) { return decoded(raw, dropNulls) },
		"arguments with nesting": func(raw []byte) (string, bool) {
			d, _ := decoded(raw, func(v any) any { return v })
			return d, !bytes.Contains(raw, []byte(`[[`))
		},
	} {
		if caught(broken) == "" {
			t.Errorf("the seeds do not catch the broken variant %q", name)
		}
	}
}

func keepNumbers(raw []byte) (string, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return "", false
	}
	out, err := json.Marshal(v)
	return string(out), err == nil
}

func mapScalars(v any, change func(any) any) any {
	switch v := v.(type) {
	case map[string]any:
		for k := range v {
			v[k] = mapScalars(v[k], change)
		}
		return v
	case []any:
		for i := range v {
			v[i] = mapScalars(v[i], change)
		}
		return v
	default:
		return change(v)
	}
}

func roundNumber(v any) any {
	if f, ok := v.(float64); ok {
		return math.Round(f*1e6) / 1e6
	}
	return v
}

func lowerString(v any) any {
	if s, ok := v.(string); ok {
		return strings.ToLower(s)
	}
	return v
}

func dropNulls(v any) any {
	if m, ok := v.(map[string]any); ok {
		for k := range m {
			if m[k] == nil {
				delete(m, k)
			}
		}
	}
	return v
}
