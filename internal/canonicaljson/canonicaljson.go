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
	r := reader{in: raw}
	v := r.value()
	if r.exponentTooLong {
		return raw, nil
	}
	return v.append(make([]byte, 0, len(raw))), nil
}

// value is an array, an object, or a scalar already in its canonical form.
type value struct {
	kind    byte // '[', '{', or 0 for a scalar
	scalar  []byte
	items   []value
	members []member
}

// member is one key and its value. key is as reader.text returns it.
type member struct {
	key   string
	value value
}

func (v value) append(out []byte) []byte {
	switch v.kind {
	case '[':
		out = append(out, '[')
		for i, item := range v.items {
			if i > 0 {
				out = append(out, ',')
			}
			out = item.append(out)
		}
		return append(out, ']')
	case '{':
		out = append(out, '{')
		for i, m := range v.members {
			if i > 0 {
				out = append(out, ',')
			}
			out = append(appendString(out, m.key), ':')
			out = m.value.append(out)
		}
		return append(out, '}')
	default:
		return append(out, v.scalar...)
	}
}

// reader reads a value that json.Valid and utf8.Valid have accepted.
type reader struct {
	in              []byte
	pos             int
	exponentTooLong bool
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

func (r *reader) value() value {
	switch c := r.next(); c {
	case '[':
		return r.array()
	case '{':
		return r.object()
	case '"':
		return value{scalar: appendString(nil, r.text())}
	case 't', 'f', 'n':
		start := r.pos
		r.pos += len("true")
		if c == 'f' {
			r.pos++
		}
		return value{scalar: r.in[start:r.pos]}
	default:
		return value{scalar: r.number()}
	}
}

func (r *reader) array() value {
	r.pos++
	v := value{kind: '['}
	for r.next() != ']' {
		if r.in[r.pos] == ',' {
			r.pos++
		}
		v.items = append(v.items, r.value())
	}
	r.pos++
	return v
}

func (r *reader) object() value {
	r.pos++
	v := value{kind: '{'}
	for r.next() != '}' {
		if r.in[r.pos] == ',' {
			r.pos++
			r.next()
		}
		key := r.text()
		r.next()
		r.pos++ // the colon
		v.members = append(v.members, member{key, r.value()})
	}
	r.pos++
	// Byte order is code point order, for the surrogates of text too.
	slices.SortStableFunc(v.members, func(a, b member) int { return strings.Compare(a.key, b.key) })
	last := v.members[:0]
	for i, m := range v.members {
		if i+1 < len(v.members) && v.members[i+1].key == m.key {
			continue
		}
		last = append(last, m)
	}
	v.members = last
	return v
}

// text reads a string. An unpaired surrogate becomes the three bytes UTF-8
// would give it, which valid UTF-8 input cannot contain.
func (r *reader) text() string {
	r.pos++ // the opening quote
	var out []byte
	for {
		c := r.in[r.pos]
		r.pos++
		switch c {
		case '"':
			return string(out)
		case '\\':
			c = r.in[r.pos]
			r.pos++
			if c != 'u' {
				if i := strings.IndexByte("bfnrt", c); i >= 0 {
					c = "\b\f\n\r\t"[i]
				}
				out = append(out, c)
				continue
			}
			unit := r.hex()
			if isHigh(unit) && r.in[r.pos] == '\\' && r.in[r.pos+1] == 'u' {
				back := r.pos
				r.pos += 2
				if low := r.hex(); isLow(low) {
					out = utf8.AppendRune(out, 0x10000+(unit-0xD800)<<10+(low-0xDC00))
					continue
				}
				r.pos = back
			}
			if isHigh(unit) || isLow(unit) {
				out = append(out, 0xED, byte(0x80|unit>>6&0x3F), byte(0x80|unit&0x3F))
				continue
			}
			out = utf8.AppendRune(out, unit)
		default:
			out = append(out, c)
		}
	}
}

func isHigh(unit rune) bool { return unit >= 0xD800 && unit <= 0xDBFF }
func isLow(unit rune) bool  { return unit >= 0xDC00 && unit <= 0xDFFF }

// hex reads four hex digits.
func (r *reader) hex() rune {
	var n rune
	for _, c := range r.in[r.pos : r.pos+4] {
		switch {
		case c <= '9':
			c -= '0'
		default:
			c = c | 0x20 - 'a' + 10
		}
		n = n<<4 | rune(c)
	}
	r.pos += 4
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

func (r *reader) number() []byte {
	start := r.pos
	for r.pos < len(r.in) && strings.IndexByte("+-.eE0123456789", r.in[r.pos]) >= 0 {
		r.pos++
	}
	text, negative := strings.CutPrefix(string(r.in[start:r.pos]), "-")
	mantissa, exponent := text, "0"
	if i := strings.IndexAny(text, "eE"); i >= 0 {
		mantissa, exponent = text[:i], text[i+1:]
	}
	exponent, below := strings.CutPrefix(exponent, "-")
	exponent = strings.TrimLeft(exponent, "+0")
	if len(exponent) > maxExponentDigits {
		r.exponentTooLong = true
		return nil
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	all := whole + fraction
	digits := strings.TrimLeft(all, "0")
	if digits == "" {
		return []byte("0")
	}
	// The value is 0.digits times ten to the power of point.
	point, _ := new(big.Int).SetString("0"+exponent, 10)
	if below {
		point.Neg(point)
	}
	point.Add(point, big.NewInt(int64(len(whole)-(len(all)-len(digits)))))
	return layout(negative, strings.TrimRight(digits, "0"), point)
}

// layout writes 0.digits times ten to the power of point. digits has no zeros
// at either end.
func layout(negative bool, digits string, point *big.Int) []byte {
	var out []byte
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
