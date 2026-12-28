package canonicaljson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// vectors reads the shared test vectors. Other implementations of the form
// read the same file.
func vectors(tb testing.TB) []vector {
	tb.Helper()
	raw, err := os.ReadFile("../../docs/contracts/golden/canonical_args.json")
	if err != nil {
		tb.Fatal(err)
	}
	var file struct {
		Cases []vector `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		tb.Fatal(err)
	}
	if len(file.Cases) == 0 {
		tb.Fatal("no vectors")
	}
	return file.Cases
}

type vector struct {
	Name        string `json:"name"`
	Input       string `json:"input"`
	InputBase64 []byte `json:"input_base64"`
	Canonical   string `json:"canonical"`
	AsSent      bool   `json:"as_sent"`
	SHA256      string `json:"sha256"`
}

func (v vector) raw() []byte {
	if v.InputBase64 != nil {
		return v.InputBase64
	}
	return []byte(v.Input)
}

func TestFormMatchesTheSharedVectors(t *testing.T) {
	for _, v := range vectors(t) {
		want := []byte(v.Canonical)
		if v.AsSent {
			want = v.raw()
		}
		got, err := Form(v.raw())
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: Form(%.80q) = %.80q, %v, want %.80q", v.Name, v.raw(), got, err, want)
			continue
		}
		if sum := sha256.Sum256(got); hex.EncodeToString(sum[:]) != v.SHA256 {
			t.Errorf("%s: the vector's sha256 is not that of its form", v.Name)
		}
	}
}

func TestFormRefusesWhatIsNotOneJSONValue(t *testing.T) {
	for _, in := range []string{
		"", " ", "{", `{"a":}`, `{"a" 1}`, "[1,]", "01", "1.", ".5", "+1", "1e", "NaN", "Infinity", "'a'", `"\x"`, `"\ud80"`,
		"\"\n\"", "1 2", "{} []", "nul", "\"\xff", "\ufeff1",
		"1 x", "{}}", `"a"]`, "1,", "1\x00", "1\v", "1\u00a0", "\"\xff\" 1", "1e" + strings.Repeat("9", 101) + " 1", "[1e" + strings.Repeat("9", 101) + ",]",
		strings.Repeat("[", 10001) + strings.Repeat("]", 10001), // as encoding/json does
		strings.Repeat(`{"b":0,"a":`, 10001) + "1" + strings.Repeat("}", 10001),
	} {
		if got, err := Form([]byte(in)); !errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("Form(%.40q) = %.40q, %v, want ErrInvalid", in, got, err)
		}
	}
}

func TestFormTakesWhiteSpaceAndDeepValues(t *testing.T) {
	const deepest = 10000 // as encoding/json
	for in, want := range map[string]string{
		" \t\r\n1 \t\r\n": "1",
		"{ } \n":          "{}",
		strings.Repeat(`{"b":0,"a":`, deepest) + "1.0" + strings.Repeat("}", deepest): strings.Repeat(`{"a":`, deepest) + "1" + strings.Repeat(`,"b":0}`, deepest),
	} {
		if got, err := Form([]byte(in)); err != nil || string(got) != want {
			t.Errorf("Form(%.40q) = %.40q, %v, want %.40q", in, got, err, want)
		}
	}
}

func TestFormDoesNotChangeItsInput(t *testing.T) {
	for _, v := range vectors(t) {
		raw := v.raw()
		before := bytes.Clone(raw)
		if _, err := Form(raw); err != nil || !bytes.Equal(raw, before) {
			t.Errorf("%s: input is now %q (%v)", v.Name, raw, err)
		}
	}
}

// TestCostGrowsWithTheInput: 1 MiB of any shape costs a bounded amount of
// memory and output, and no shape makes the exponent expand.
func TestCostGrowsWithTheInput(t *testing.T) {
	const size = 1 << 20
	fill := func(open, unit, end string) string {
		return open + strings.Repeat(unit, size/len(unit)) + end
	}
	keys := &strings.Builder{}
	for i := 0; keys.Len() < size; i++ {
		fmt.Fprintf(keys, `"%s%07d":1,`, strings.Repeat("k", 200), i*7919%10000)
	}
	deep := strings.Repeat(`{"b":0,"a":`, 9000)
	nested := `{"c":{"b":[{"b":1,"a":2}],"a":3},"b":{"b":{"b":1,"a":2},"a":3},"a":0},`
	for name, in := range map[string]string{
		"digits":              fill("", "7", ""),
		"digits of a zero":    fill("0.", "0", ""),
		"fraction digits":     fill("0.", "3", "e-5"),
		"exponent digits":     fill("1e", "9", ""),
		"exponent zeros":      fill("1e", "0", "5"),
		"huge exponent":       "1e999999999",
		"many long exponents": fill("[", "1e"+strings.Repeat("9", 100)+",", "0]"),
		"numbers that grow":   fill("[", "1e20,", "0]"),
		"text that grows":     fill(`"`, "<", `"`),
		"unpaired surrogates": fill(`"`, `\uD800`, `"`),
		"empty arrays":        fill("[", "[],", "0]"),
		"keys alike":          "{" + keys.String() + `"z":0}`,
		"one key repeated":    fill("{", `"a":1,`, `"a":2}`),
		"nested and unsorted": fill("[", nested, "0]"),
		"deep objects":        deep + fill(`"`, "x", `"`) + strings.Repeat("}", 9000),
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		got, err := Form([]byte(in))
		took := time.Since(start)
		runtime.ReadMemStats(&after)
		allocated := after.TotalAlloc - before.TotalAlloc
		t.Logf("%-20s %8d bytes in, %8d out, %4d MiB allocated, %v", name, len(in), len(got), allocated>>20, took.Round(time.Microsecond))
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if len(got) > maxGrowth*len(in) {
			t.Errorf("%s: %d bytes became %d", name, len(in), len(got))
		}
		if allocated > 64<<20 {
			t.Errorf("%s: allocated %d MiB for %d bytes", name, allocated>>20, len(in))
		}
		if took > 20*time.Second { // far above any normal run, race detector included
			t.Errorf("%s: took %v", name, took)
		}
	}
}

// maxGrowth is the most a form is longer than its input: "<" becomes \u003c,
// and 1e20 becomes 21 digits.
const maxGrowth = 6

func TestFormIsValidJSONUnlessAsSent(t *testing.T) {
	for _, v := range vectors(t) {
		if got, _ := Form(v.raw()); !v.AsSent && (!json.Valid(got) || !utf8.Valid(got)) {
			t.Errorf("%s: %q is not JSON in UTF-8", v.Name, got)
		}
	}
}
