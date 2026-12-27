// Package canonicaljson writes JSON tool arguments in one canonical form, so
// that equal arguments have equal bytes and large numbers are kept exactly.
//
// The form, for every implementation of it:
//
//   - A number is its exact decimal value, never read through a float, in the
//     layout JavaScript uses: plain digits from 1e-6 up to but not including
//     1e21, otherwise d.ddde+N or d.ddde-N. 1, 1.0 and 10e-1 are all 1, and -0
//     is 0.
//   - A string is UTF-8, with ", \, control characters, <, >, &, U+2028 and
//     U+2029 escaped as encoding/json escapes them. An unpaired surrogate is
//     \u and four lower-case hex digits.
//   - Object keys are sorted by code point. The last of several equal keys
//     counts.
//   - Input that is not valid UTF-8, or that has an exponent of more than
//     maxExponentDigits digits, is its own form: the bytes as sent.
//
// docs/contracts/golden/canonical_args.json has the shared test vectors.
package canonicaljson

import (
	"cmp"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrInvalid means the input is not one JSON value, or is nested deeper than
// encoding/json accepts.
var ErrInvalid = errors.New("canonicaljson: not a JSON value")

// maxExponentDigits bounds the arithmetic on an exponent. Leading zeros do not
// count.
const maxExponentDigits = 100

// Form returns the canonical form of one JSON value. Its cost and the length
// of the result are bounded by the length of raw. It does not change raw, and
// the result may share memory with it.
func Form(raw []byte) ([]byte, error) {
	if !json.Valid(raw) {
		return nil, ErrInvalid
	}
	if !utf8.Valid(raw) {
		return raw, nil
	}
	r := reader{in: string(raw)}
	r.scan()
	if r.exponentTooLong {
		return raw, nil
	}
	slices.SortFunc(r.unsorted, func(a, b object) int { return a.start - b.start })
	r.pos, r.out = 0, make([]byte, 0, len(raw))
	r.write()
	return r.out, nil
}

// reader reads a value that json.Valid and utf8.Valid have accepted, twice:
// scan finds the objects whose keys are not in order yet, and write writes the
// form. It holds no tree of the value, which would take many times its size.
type reader struct {
	in              string
	pos             int
	exponentTooLong bool
	open            []member // of the objects that scan is inside of
	unsorted        []object
	out             []byte
}

// object is an object whose members have to be written in another order.
type object struct {
	start, end int
	members    []member
}

// member is one key, as reader.text returns it, and where its value starts.
type member struct {
	key   string
	value int
}

// next skips white space and returns the byte after it without consuming it.
func (r *reader) next() byte {
	for {
		switch c := r.in[r.pos]; c {
		case ' ', '\t', '\r', '\n':
			r.pos++
		default:
			return c
		}
	}
}

// more reports whether an array or object has another item, and moves to it.
// Otherwise it moves past the end.
func (r *reader) more(end byte) bool {
	switch r.next() {
	case end:
		r.pos++
		return false
	case ',':
		r.pos++
		r.next()
	}
	return true
}

// key reads a member's key and moves to its value.
func (r *reader) key() string {
	key := r.text()
	r.next()
	r.pos++ // the colon
	return key
}

// scan moves past one value.
func (r *reader) scan() {
	switch r.next() {
	case '[':
		r.pos++
		for r.more(']') {
			r.scan()
		}
	case '{':
		o, first, sorted := object{start: r.pos}, len(r.open), true
		r.pos++
		for r.more('}') {
			m := member{key: r.key(), value: r.pos}
			sorted = sorted && (len(r.open) == first || r.open[len(r.open)-1].key < m.key)
			r.open = append(r.open, m)
			r.scan()
		}
		if !sorted {
			o.end, o.members = r.pos, inOrder(r.open[first:])
			r.unsorted = append(r.unsorted, o)
		}
		r.open = r.open[:first]
	case '"':
		r.quoted()
	default:
		if _, _, exponent, _ := split(r.token()); len(exponent) > maxExponentDigits {
			r.exponentTooLong = true
		}
	}
}

// inOrder returns the members to write, sorted.
func inOrder(members []member) []member {
	// Byte order is code point order, for the surrogates of text too.
	slices.SortFunc(members, func(a, b member) int {
		return cmp.Or(strings.Compare(a.key, b.key), a.value-b.value)
	})
	last := members[:0]
	for i, m := range members {
		if i+1 < len(members) && members[i+1].key == m.key {
			continue
		}
		last = append(last, m)
	}
	return slices.Clone(last)
}

// write writes the form of one value to out and moves past the value.
func (r *reader) write() {
	switch c := r.next(); c {
	case '[':
		r.pos++
		r.out = append(r.out, '[')
		for i := 0; r.more(']'); i++ {
			if i > 0 {
				r.out = append(r.out, ',')
			}
			r.write()
		}
		r.out = append(r.out, ']')
	case '{':
		r.out = append(r.out, '{')
		i, unsorted := slices.BinarySearchFunc(r.unsorted, r.pos, func(o object, start int) int { return o.start - start })
		if unsorted {
			o := r.unsorted[i]
			for i, m := range o.members {
				r.pos = m.value
				r.member(i, m.key)
			}
			r.pos = o.end
		} else {
			r.pos++
			for i := 0; r.more('}'); i++ {
				r.member(i, r.key())
			}
		}
		r.out = append(r.out, '}')
	case '"':
		r.out = appendString(r.out, r.text())
	case 't', 'f', 'n':
		r.out = append(r.out, r.token()...)
	default:
		r.out = appendNumber(r.out, r.token())
	}
}

// member writes one member, whose value is next.
func (r *reader) member(i int, key string) {
	if i > 0 {
		r.out = append(r.out, ',')
	}
	r.out = append(appendString(r.out, key), ':')
	r.write()
}

// token reads a number or a literal.
func (r *reader) token() string {
	start := r.pos
	for r.pos < len(r.in) && strings.IndexByte(" \t\r\n,]}", r.in[r.pos]) < 0 {
		r.pos++
	}
	return r.in[start:r.pos]
}

// quoted reads a string and returns what is between its quotes.
func (r *reader) quoted() string {
	r.pos++
	start := r.pos
	for r.in[r.pos] != '"' {
		if r.in[r.pos] == '\\' {
			r.pos++
		}
		r.pos++
	}
	r.pos++
	return r.in[start : r.pos-1]
}

// text reads a string. An unpaired surrogate becomes the three bytes UTF-8
// would give it, which valid UTF-8 input cannot contain.
func (r *reader) text() string {
	in := r.quoted()
	if strings.IndexByte(in, '\\') < 0 {
		return in
	}
	var out strings.Builder
	out.Grow(len(in))
	for {
		i := strings.IndexByte(in, '\\')
		if i < 0 {
			out.WriteString(in)
			return out.String()
		}
		out.WriteString(in[:i])
		c := in[i+1]
		in = in[i+2:]
		if c != 'u' {
			if i := strings.IndexByte("bfnrt", c); i >= 0 {
				c = "\b\f\n\r\t"[i]
			}
			out.WriteByte(c)
			continue
		}
		unit := codeUnit(in)
		in = in[4:]
		if isHigh(unit) && strings.HasPrefix(in, `\u`) {
			if low := codeUnit(in[2:]); isLow(low) {
				out.WriteRune(0x10000 + (unit-0xD800)<<10 + (low - 0xDC00))
				in = in[6:]
				continue
			}
		}
		if isHigh(unit) || isLow(unit) {
			out.Write([]byte{0xED, byte(0x80 | unit>>6&0x3F), byte(0x80 | unit&0x3F)})
			continue
		}
		out.WriteRune(unit)
	}
}

func isHigh(unit rune) bool { return unit >= 0xD800 && unit <= 0xDBFF }
func isLow(unit rune) bool  { return unit >= 0xDC00 && unit <= 0xDFFF }

// codeUnit is the value of the four hex digits that s starts with.
func codeUnit(s string) rune {
	var n rune
	for _, c := range s[:4] {
		switch {
		case c <= '9':
			c -= '0'
		default:
			c = c | 0x20 - 'a' + 10
		}
		n = n<<4 | c
	}
	return n
}

const hexDigits = "0123456789abcdef"

// appendString writes what reader.text returned.
func appendString(out []byte, s string) []byte {
	escape := func(unit rune) {
		out = append(out, '\\', 'u', hexDigits[unit>>12&0xF], hexDigits[unit>>8&0xF], hexDigits[unit>>4&0xF], hexDigits[unit&0xF])
	}
	out = append(out, '"')
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == utf8.RuneError && n == 1: // an unpaired surrogate
			n = 3
			escape(0xD000 | rune(s[i+1]&0x3F)<<6 | rune(s[i+2]&0x3F))
		case c == '"' || c == '\\':
			out = append(out, '\\', byte(c))
		case strings.ContainsRune("\b\f\n\r\t", c):
			out = append(out, '\\', "bfnrt"[strings.IndexRune("\b\f\n\r\t", c)])
		case c < ' ' || strings.ContainsRune("<>&\u2028\u2029", c):
			escape(c)
		default:
			out = append(out, s[i:i+n]...)
		}
		i += n
	}
	return append(out, '"')
}

// split splits a number into its parts. exponent has no sign and no leading
// zeros; below is set when it is negative.
func split(number string) (negative bool, mantissa, exponent string, below bool) {
	mantissa, negative = strings.CutPrefix(number, "-")
	if i := strings.IndexAny(mantissa, "eE"); i >= 0 {
		mantissa, exponent = mantissa[:i], mantissa[i+1:]
	}
	exponent, below = strings.CutPrefix(exponent, "-")
	return negative, mantissa, strings.TrimLeft(exponent, "+0"), below
}

// appendNumber writes a number whose exponent is within the limit.
func appendNumber(out []byte, number string) []byte {
	negative, mantissa, exponent, below := split(number)
	whole, fraction, _ := strings.Cut(mantissa, ".")
	all := whole + fraction
	digits := strings.TrimLeft(all, "0")
	if digits == "" {
		return append(out, '0')
	}
	// The value is 0.digits times ten to the power of point.
	point, _ := new(big.Int).SetString("0"+exponent, 10)
	if below {
		point.Neg(point)
	}
	point.Add(point, big.NewInt(int64(len(whole)-(len(all)-len(digits)))))
	return layout(out, negative, strings.TrimRight(digits, "0"), point)
}

// layout writes 0.digits times ten to the power of point. digits has no zeros
// at either end.
func layout(out []byte, negative bool, digits string, point *big.Int) []byte {
	if negative {
		out = append(out, '-')
	}
	if point.Cmp(big.NewInt(-6)) > 0 && point.Cmp(big.NewInt(21)) <= 0 {
		n := int(point.Int64())
		switch {
		case n <= 0:
			out = append(append(out, "0."...), strings.Repeat("0", -n)...)
			return append(out, digits...)
		case n >= len(digits):
			return append(append(out, digits...), strings.Repeat("0", n-len(digits))...)
		default:
			return append(append(append(out, digits[:n]...), '.'), digits[n:]...)
		}
	}
	out = append(out, digits[0])
	if len(digits) > 1 {
		out = append(append(out, '.'), digits[1:]...)
	}
	out = append(out, 'e')
	power := new(big.Int).Sub(point, big.NewInt(1))
	if power.Sign() > 0 {
		out = append(out, '+')
	}
	return power.Append(out, 10)
}
