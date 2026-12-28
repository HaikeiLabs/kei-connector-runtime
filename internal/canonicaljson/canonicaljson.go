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
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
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
	if !utf8.Valid(raw) {
		return asSent(raw)
	}
	// The value is written as it is read, with its members in the order sent.
	// Members that are out of order are moved at the end. There is no tree of
	// the value, which would take many times its size.
	in, out := string(raw), make([]byte, 0, len(raw))
	var open []member     // of the objects that d is inside of
	var unsorted []object // in out
	d := jsontext.NewDecoder(bytes.NewBuffer(raw), jsontext.AllowDuplicateNames(true), jsontext.AllowInvalidUTF8(true))
	for {
		// n counts the items before this one, keys and values alike.
		parent, n := d.StackIndex(d.StackDepth())
		kind := d.PeekKind()
		if parent == '{' && n > 0 && n%2 == 0 {
			open[len(open)-1].end = len(out)
		}
		switch {
		case parent == jsontext.KindInvalid && n > 0: // after the value
			if _, err := d.ReadToken(); err != io.EOF {
				return nil, ErrInvalid
			}
			if len(unsorted) == 0 {
				return out, nil
			}
			slices.SortFunc(unsorted, func(a, b object) int { return a.start - b.start })
			return arrange(make([]byte, 0, len(out)), out, unsorted, 0, len(out)), nil
		case kind == '}' || kind == ']' || n == 0:
		case parent == '{' && n%2 == 1:
			out = append(out, ':')
		default:
			out = append(out, ',')
		}
		switch kind {
		case '{', '[', ']', '}':
			if _, err := d.ReadToken(); err != nil {
				return nil, ErrInvalid
			}
			if kind == '}' {
				first := len(open) - int(n/2)
				if members := open[first:]; !inOrder(members) {
					o := object{start: members[0].start - 1, end: len(out)}
					o.members = sorted(members)
					unsorted = append(unsorted, o)
				}
				open = open[:first]
			}
			out = append(out, byte(kind))
			continue
		}
		token, err := d.ReadValue()
		if err != nil {
			return nil, ErrInvalid
		}
		end := int(d.InputOffset())
		value := in[end-len(token) : end]
		switch kind {
		case '"':
			s := text(value[1 : len(value)-1])
			if parent == '{' && n%2 == 0 {
				open = append(open, member{key: s, start: len(out)})
			}
			out = appendString(out, s)
		case '0':
			if _, _, exponent, _ := split(value); len(exponent) > maxExponentDigits {
				return asSent(raw)
			}
			out = appendNumber(out, value)
		default:
			out = append(out, value...)
		}
	}
}

// asSent returns raw as its own form.
func asSent(raw []byte) ([]byte, error) {
	if !json.Valid(raw) {
		return nil, ErrInvalid
	}
	return raw, nil
}

// object is an object that was written with its members out of order. start is
// the position of its opening brace and end that of its closing one.
type object struct {
	start, end int
	members    []member
}

// member is one key, as text returns it, and where the member was written.
type member struct {
	key        string
	start, end int
}

// inOrder reports whether the members are sorted and no two keys are equal.
func inOrder(members []member) bool {
	for i := 1; i < len(members); i++ {
		if members[i-1].key >= members[i].key {
			return false
		}
	}
	return true
}

// arrange appends in[start:end] to out, with the members of the unsorted
// objects in it in order.
func arrange(out, in []byte, unsorted []object, start, end int) []byte {
	for {
		i, _ := slices.BinarySearchFunc(unsorted, start, func(o object, start int) int { return o.start - start })
		if i == len(unsorted) || unsorted[i].start >= end {
			return append(out, in[start:end]...)
		}
		o := unsorted[i]
		out = append(out, in[start:o.start+1]...)
		for i, m := range o.members {
			if i > 0 {
				out = append(out, ',')
			}
			out = arrange(out, in, unsorted, m.start, m.end)
		}
		start = o.end
	}
}

// sorted returns the members to write, in order.
func sorted(members []member) []member {
	// Byte order is code point order, for the surrogates of text too.
	slices.SortFunc(members, func(a, b member) int {
		return cmp.Or(strings.Compare(a.key, b.key), a.start-b.start)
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

// text returns the string that is written as in between its quotes. An unpaired
// surrogate becomes the three bytes UTF-8 would give it, which valid UTF-8
// input cannot contain.
func text(in string) string {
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
		if strings.HasPrefix(in, `\u`) {
			if pair := utf16.DecodeRune(unit, codeUnit(in[2:])); pair != utf8.RuneError {
				out.WriteRune(pair)
				in = in[6:]
				continue
			}
		}
		if utf16.IsSurrogate(unit) {
			out.Write([]byte{0xED, byte(0x80 | unit>>6&0x3F), byte(0x80 | unit&0x3F)})
			continue
		}
		out.WriteRune(unit)
	}
}

// codeUnit is the value of the four hex digits that s starts with.
func codeUnit(s string) rune {
	n, _ := strconv.ParseUint(s[:4], 16, 16)
	return rune(n)
}

const hexDigits = "0123456789abcdef"

// appendString writes what text returned.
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
