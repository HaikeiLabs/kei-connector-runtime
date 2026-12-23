package canonicaljson

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"math/big"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// These tests decide which values are equal with a second reading of the JSON
// that shares nothing with Form: numbers are exact rationals, strings are
// UTF-16 units, and objects are maps.

// node is one JSON value: a *big.Rat, a string of UTF-16 units, a literal, a
// []node, or a map from keys (as strings of units) to nodes.
type node any

type (
	units   string // each unit as two bytes, high byte first
	literal string
)

// readNode reads valid JSON in UTF-8. ok is false when a number is too large
// or too small to compare as a rational.
func readNode(raw []byte) (n node, ok bool) {
	return readNodeUpTo(raw, 400)
}

// readNodeUpTo reads exponents up to limit. The form of a long run of digits
// has an exponent as large as the run is long.
func readNodeUpTo(raw []byte, limit int) (n node, ok bool) {
	p := &nodeParser{in: raw, ok: true, limit: limit}
	n = p.value()
	return n, p.ok
}

type nodeParser struct {
	in           []byte
	pos          int
	limit        int
	ok           bool
	negativeZero bool
}

func (p *nodeParser) skip() byte {
	for bytes.IndexByte([]byte(" \t\r\n"), p.in[p.pos]) >= 0 {
		p.pos++
	}
	return p.in[p.pos]
}

func (p *nodeParser) value() node {
	switch p.skip() {
	case '{':
		out := map[units]node{}
		for p.pos++; p.skip() != '}'; {
			if p.in[p.pos] == ',' {
				p.pos++
				p.skip()
			}
			key := p.str()
			p.skip()
			p.pos++
			out[key] = p.value()
		}
		p.pos++
		return out
	case '[':
		out := []node{}
		for p.pos++; p.skip() != ']'; {
			if p.in[p.pos] == ',' {
				p.pos++
			}
			out = append(out, p.value())
		}
		p.pos++
		return out
	case '"':
		return p.str()
	}
	end := p.pos
	for end < len(p.in) && bytes.IndexByte([]byte(" \t\r\n,]}"), p.in[end]) < 0 {
		end++
	}
	word := string(p.in[p.pos:end])
	p.pos = end
	if strings.ContainsAny(word[:1], "tfn") {
		return literal(word)
	}
	if i := strings.IndexAny(word, "eE"); i >= 0 {
		if e, err := strconv.Atoi(word[i+1:]); err != nil || e > p.limit || e < -p.limit {
			p.ok = false
			return nil
		}
	}
	n, ok := new(big.Rat).SetString(word)
	if !ok {
		panic("number not read: " + word)
	}
	if n.Sign() == 0 && word[0] == '-' {
		p.negativeZero = true
	}
	return n
}

func (p *nodeParser) str() units {
	end := p.pos + 1
	for p.in[end] != '"' {
		if p.in[end] == '\\' {
			end++
		}
		end++
	}
	text := p.in[p.pos+1 : end]
	p.pos = end + 1
	var out []uint16
	for len(text) > 0 {
		switch {
		case text[0] != '\\':
			c, n := utf8.DecodeRune(text)
			out = utf16.AppendRune(out, c)
			text = text[n:]
		case text[1] == 'u':
			unit, err := strconv.ParseUint(string(text[2:6]), 16, 16)
			if err != nil {
				panic(err)
			}
			out = append(out, uint16(unit))
			text = text[6:]
		default:
			short := map[byte]uint16{'b': 8, 'f': 12, 'n': 10, 'r': 13, 't': 9}
			unit, ok := short[text[1]]
			if !ok {
				unit = uint16(text[1])
			}
			out = append(out, unit)
			text = text[2:]
		}
	}
	var s strings.Builder
	for _, unit := range out {
		s.WriteByte(byte(unit >> 8))
		s.WriteByte(byte(unit))
	}
	return units(s.String())
}

func sameNode(a, b node) bool {
	switch a := a.(type) {
	case *big.Rat:
		b, ok := b.(*big.Rat)
		return ok && a.Cmp(b) == 0
	case []node:
		b, ok := b.([]node)
		return ok && slices.EqualFunc(a, b, sameNode)
	case map[units]node:
		b, ok := b.(map[units]node)
		return ok && maps.EqualFunc(a, b, sameNode)
	default: // units and literals; their types keep "true" apart from true
		switch b.(type) {
		case units, literal:
			return a == b
		}
		return false
	}
}

// respell writes n with random key order, white space, number spelling,
// string escapes and overridden duplicate keys. The value is the same.
func respell(r *rand.Rand, n node) string {
	space := func() string { return []string{"", "", " ", "\n", "\t ", "\r\n"}[r.IntN(6)] }
	switch n := n.(type) {
	case *big.Rat:
		return space() + respellNumber(r, n) + space()
	case units:
		return space() + respellString(r, n) + space()
	case literal:
		return space() + string(n) + space()
	case []node:
		parts := make([]string, len(n))
		for i, item := range n {
			parts[i] = respell(r, item)
		}
		return "[" + space() + strings.Join(parts, ",") + "]" + space()
	case map[units]node:
		keys := slices.Sorted(maps.Keys(n))
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })
		var parts []string
		for _, key := range keys {
			if r.IntN(4) == 0 {
				parts = append([]string{respellString(r, key) + `:{"overridden":1}`}, parts...)
			}
			parts = append(parts, respellString(r, key)+space()+":"+respell(r, n[key]))
		}
		return "{" + space() + strings.Join(parts, ",") + "}"
	}
	panic("not a node")
}

func respellNumber(r *rand.Rand, n *big.Rat) string {
	if n.Sign() == 0 {
		return []string{"0", "-0", "0.00", "-0e7", "0E-3"}[r.IntN(5)]
	}
	shift := r.IntN(60) - 30
	power := new(big.Rat).SetInt(new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(max(shift, -shift))), nil))
	if shift > 0 {
		power.Inv(power)
	}
	scaled := new(big.Rat).Mul(n, power)
	places, exact := scaled.FloatPrec()
	if !exact {
		panic("not a decimal: " + n.String())
	}
	text := scaled.FloatString(places)
	if r.IntN(2) == 0 {
		if places == 0 {
			text += "."
		}
		text += strings.Repeat("0", 1+r.IntN(3))
	}
	sign := ""
	if shift >= 0 {
		sign = []string{"", "+"}[r.IntN(2)]
	} else {
		sign, shift = "-", -shift
	}
	return text + []string{"e", "E"}[r.IntN(2)] + sign + strings.Repeat("0", r.IntN(3)) + strconv.Itoa(shift)
}

func respellString(r *rand.Rand, s units) string {
	var out strings.Builder
	out.WriteByte('"')
	for i := 0; i < len(s); i += 2 {
		unit := rune(s[i])<<8 | rune(s[i+1])
		if utf16.IsSurrogate(unit) && i+3 < len(s) && r.IntN(2) == 0 {
			if c := utf16.DecodeRune(unit, rune(s[i+2])<<8|rune(s[i+3])); c != utf8.RuneError {
				out.WriteRune(c)
				i += 2
				continue
			}
		}
		if unit < ' ' || unit == '"' || unit == '\\' || utf16.IsSurrogate(unit) || r.IntN(4) == 0 {
			fmt.Fprintf(&out, []string{`\u%04x`, `\u%04X`}[r.IntN(2)], unit)
		} else {
			out.WriteRune(unit)
		}
	}
	return out.String() + `"`
}

// checkSameValue: every spelling of a value has one form, the form reads back
// as the value, and the form is its own form.
func checkSameValue(raw []byte, seed uint64) string {
	form, err := Form(raw)
	if (err == nil) != json.Valid(raw) {
		return fmt.Sprintf("Form(%q): %v", raw, err)
	}
	if err != nil {
		return ""
	}
	if len(form) > maxGrowth*len(raw) {
		return fmt.Sprintf("%d bytes became %d", len(raw), len(form))
	}
	if again, err := Form(form); err != nil || !bytes.Equal(again, form) {
		return fmt.Sprintf("the form of %q is %q, whose form is %q (%v)", raw, form, again, err)
	}
	if !utf8.Valid(raw) {
		if !bytes.Equal(form, raw) {
			return fmt.Sprintf("%q is not UTF-8 but became %q", raw, form)
		}
		return ""
	}
	n, ok := readNode(raw)
	if !ok {
		return ""
	}
	if back, ok := readNodeUpTo(form, 400+len(raw)); !ok || !sameNode(n, back) {
		return fmt.Sprintf("%q became %q, another value", raw, form)
	}
	other := []byte(respell(rand.New(rand.NewPCG(seed, 0)), n))
	if m, ok := readNode(other); !json.Valid(other) || !ok || !sameNode(n, m) {
		if !ok {
			return "" // the new spelling needs a larger exponent than readNode takes
		}
		return fmt.Sprintf("test bug: respelled %q as %q", raw, other)
	}
	if got, err := Form(other); err != nil || !bytes.Equal(got, form) {
		return fmt.Sprintf("one value, two forms:\n %q -> %q\n %q -> %q (%v)", raw, form, other, got, err)
	}
	return ""
}

// checkPair: two inputs have one form only if they are one value.
func checkPair(a, b []byte) string {
	fa, errA := Form(a)
	fb, errB := Form(b)
	if errA != nil || errB != nil {
		return ""
	}
	oneForm := bytes.Equal(fa, fb)
	if !utf8.Valid(a) || !utf8.Valid(b) {
		if oneForm != bytes.Equal(a, b) {
			return fmt.Sprintf("bytes that are not UTF-8: %q and %q, one form = %v", a, b, oneForm)
		}
		return ""
	}
	na, okA := readNode(a)
	nb, okB := readNode(b)
	if !okA || !okB {
		return ""
	}
	if oneValue := sameNode(na, nb); oneForm != oneValue {
		return fmt.Sprintf("one value = %v, one form = %v:\n %q -> %q\n %q -> %q", oneValue, oneForm, a, fa, b, fb)
	}
	return ""
}

// checkUnchanged: input that encoding/json reads without loss keeps the bytes
// encoding/json writes for it. Only a negative zero differs.
func checkUnchanged(raw []byte) (problem string, compared bool) {
	var v any
	if !utf8.Valid(raw) || json.Unmarshal(raw, &v) != nil {
		return "", false
	}
	before, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	p := &nodeParser{in: raw, ok: true, limit: 400}
	n := p.value()
	back, ok := readNode(before)
	if !p.ok || !ok || p.negativeZero || !sameNode(n, back) {
		return "", false
	}
	if form, err := Form(raw); err != nil || !bytes.Equal(form, before) {
		return fmt.Sprintf("%q was %q and is now %q (%v)", raw, before, form, err), true
	}
	return "", true
}

var valueSeeds = []string{
	`{}`, `[]`, `null`, `""`, `0`, `-0`, `{"":0}`, `9007199254740993`, `-123456789012345678.5`, `1e300`, `1e-300`, `0.1000000000000000055`,
	`{"command":"ls -la && echo \"<done>\"","timeout":120000}`,
	`{"b":[1,2.50,{"y":true,"x":null}],"a":{"d":-0.001,"c":1e3}}`,
	`{"text":"caf\u00e9 \ud83d\ude00 \u2028 \u0000 \/ \\","key \n":"tab\t"}`,
	`{"\uD800":1,"\ue000":"\udfff\ud83d","😀":"\ud83d\ud83d\ude00"}`,
	`[[[[]],{"a":{"a":{"a":{}}}},"1",1,true,"true","null"]]`,
	`{"a":1,"a":{"b":[2,2]},"b":"` + strings.Repeat("long ", 50) + `"}`,
	"\"\xff\"",
	"1" + strings.Repeat("0", 401),
}

var pairSeeds = [][2]string{
	{`9007199254740992`, `9007199254740993`}, {`0.1`, `0.10000000000000001`}, {`1e300`, `1.0000000000000000001e300`},
	{`0`, `-0`}, {`1`, `1.0`}, {`100`, `1E+2`}, {`1`, `"1"`}, {`null`, `"null"`}, {`1`, `-1`}, {`1e-7`, `0`}, {`1e21`, `1e20`},
	{`"\ud800"`, `"\ud801"`}, {`"\ud800"`, `"\uD800"`}, {`"\ud800"`, `"\ufffd"`}, {`"\ud800"`, `"\\ud800"`}, {"\"\x80\"", "\"\x81\""},
	{"\"\x80\"", `"\ufffd"`}, {`"\ude00\ud83d"`, `"\ud83d\ude00"`}, {`"<&>"`, `"\u003C\u0026\u003e"`}, {`"A"`, `"a"`}, {`"é"`, `"e\u0301"`},
	{`{"a":1,"b":2}`, `{"b":2,"a":1}`}, {`{"a":1,"b":2}`, `{"a":2,"b":1}`}, {`{"a":1,"a":2}`, `{"a":2}`}, {`{"a":1,"a":2}`, `{"a":1}`},
	{`{"a":null}`, `{}`}, {`[1,2]`, `[2,1]`}, {`[]`, `{}`}, {`{"a":{"b":1}}`, `{"a.b":1}`},
}

func FuzzOneValueHasOneForm(f *testing.F) {
	for i, s := range valueSeeds {
		f.Add([]byte(s), uint64(i))
	}
	for _, v := range vectors(f) {
		f.Add(v.raw(), uint64(1))
	}
	f.Fuzz(func(t *testing.T, raw []byte, seed uint64) {
		if problem := checkSameValue(raw, seed); problem != "" {
			t.Fatal(problem)
		}
	})
}

func FuzzDifferentValuesHaveDifferentForms(f *testing.F) {
	for _, p := range pairSeeds {
		f.Add([]byte(p[0]), []byte(p[1]))
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		if problem := checkPair(a, b); problem != "" {
			t.Fatal(problem)
		}
	})
}

func FuzzOrdinaryInputIsUnchanged(f *testing.F) {
	for _, s := range valueSeeds {
		f.Add([]byte(s))
	}
	for _, v := range vectors(f) {
		f.Add(v.raw())
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if problem, _ := checkUnchanged(raw); problem != "" {
			t.Fatal(problem)
		}
	})
}

// TestRandomValues runs all three checks on many made-up values, so a pull
// request covers more than the fuzz seeds.
func TestRandomValues(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	compared := 0
	for i := range 20000 {
		raw := []byte(randomValue(r, 3))
		if problem := checkSameValue(raw, uint64(i)); problem != "" {
			t.Fatal(problem)
		}
		// A small change usually makes another value, and sometimes does not.
		near := bytes.Clone(raw)
		near[r.IntN(len(near))] = `0123456789abe.-" {}[],:\u`[r.IntN(25)]
		if problem := checkPair(raw, near); problem != "" {
			t.Fatal(problem)
		}
		problem, ok := checkUnchanged(raw)
		if problem != "" {
			t.Fatal(problem)
		}
		if ok {
			compared++
		}
	}
	if compared < 5000 {
		t.Errorf("only %d of 20000 values were ordinary input", compared)
	}
	// Every character, written plainly and as an escape.
	for c := rune(0); c <= utf8.MaxRune; c++ {
		if c%97 != 0 && c > 0x3000 && (c < 0xD700 || c > 0xE100) {
			continue
		}
		for _, raw := range []string{string(c), fmt.Sprintf(`\u%04X`, min(c, 0xFFFF))} {
			raw = `"` + raw + `"`
			if problem := checkSameValue([]byte(raw), 0); problem != "" && json.Valid([]byte(raw)) {
				t.Fatal(problem)
			}
			if problem, _ := checkUnchanged([]byte(raw)); problem != "" {
				t.Fatal(problem)
			}
		}
	}
}

func randomValue(r *rand.Rand, depth int) string {
	digits := func(n int) string {
		out := strconv.Itoa(1 + r.IntN(9))
		for range r.IntN(n) {
			out += strconv.Itoa(r.IntN(10))
		}
		return out
	}
	str := func() string {
		out := `"`
		for range r.IntN(6) {
			out += []string{"a", "b", "é", "😀", "<", "&", `\n`, `\u0001`, `\uD83D`, `\ude00`, `\\`, `\"`, "\u2028", "\ufffd", "\uffff"}[r.IntN(15)]
		}
		return out + `"`
	}
	kind := r.IntN(8)
	if depth == 0 {
		kind = r.IntN(6)
	}
	switch kind {
	case 0:
		return []string{"true", "false", "null", "0", "-0"}[r.IntN(5)]
	case 1:
		return digits(24)
	case 2:
		return "-" + digits(6) + "." + digits(24)
	case 3:
		return digits(5) + "e" + strconv.Itoa(r.IntN(60)-30)
	case 4, 5:
		return str()
	case 6:
		var parts []string
		for range r.IntN(4) {
			parts = append(parts, randomValue(r, depth-1))
		}
		return "[" + strings.Join(parts, ",") + "]"
	default:
		var parts []string
		for range r.IntN(4) {
			parts = append(parts, str()+":"+randomValue(r, depth-1))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
}
