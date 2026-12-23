package hooks

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"filippo.io/age"
)

// The largest arguments a hook holds cost it a bounded amount of memory,
// whatever their shape. All allocations count, not only the peak.
func TestLargeArgumentsMemoryIsBounded(t *testing.T) {
	fill := func(open, unit, end string) string {
		return open + strings.Repeat(unit, (maxArgsBytes-len(open)-len(end))/len(unit)) + end
	}
	for name, args := range map[string]string{
		"text":              fill(`{"a":"`, `line\n`, `"}`),
		"text that grows":   fill(`{"a":"`, `<`, `"}`),
		"rows":              fill(`{"rows":[`, `{"name":"n","id":123456,"ok":true},`, `{}]}`),
		"short items":       fill(`{"a":[`, `0,`, `0]}`),
		"empty arrays":      fill(`{"a":[`, `[],`, `0]}`),
		"empty objects":     fill(`{"a":[`, `{},`, `0]}`),
		"one repeated key":  fill(`{"b":{`, `"a":1,`, `"a":2}}`),
		"unsorted objects":  fill(`{"a":[`, `{"b":0,"a":0},`, `0]}`),
		"numbers that grow": fill(`{"a":[`, `1e20,`, `0]}`),
	} {
		t.Run(name, func(t *testing.T) {
			input := `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"tu","tool_name":"Write","tool_input":` + args + `}`
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			records := inPhase(runHook(t, t.TempDir(), "codex", strings.NewReader(input)), "pre")
			runtime.ReadMemStats(&after)
			if len(records) != 1 || records[0].ArgsStatus != "" {
				t.Fatalf("records %+v, want one with its arguments", records)
			}
			used := after.TotalAlloc - before.TotalAlloc
			t.Logf("allocated %d MiB", used>>20)
			if used > 64*maxArgsBytes {
				t.Errorf("allocated %d MiB for %d MiB of arguments", used>>20, len(args)>>20)
			}
		})
	}
}

// The shared vectors hold for the record a hook writes, for every harness.
func TestHookRecordsUseTheSharedForm(t *testing.T) {
	raw, err := os.ReadFile("../../docs/contracts/golden/canonical_args.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Cases []struct {
			Name        string `json:"name"`
			Input       string `json:"input"`
			InputBase64 []byte `json:"input_base64"`
			SHA256      string `json:"sha256"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Cases) == 0 {
		t.Fatalf("%d cases, %v", len(file.Cases), err)
	}
	for _, kind := range hookKinds {
		for _, c := range file.Cases {
			args := c.InputBase64
			if args == nil {
				args = []byte(c.Input)
			}
			// A field's value starts and ends without white space.
			if len(bytes.TrimSpace(args)) != len(args) {
				continue
			}
			input := `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"tu","tool_name":"Write","tool_input":` + string(args) + `}`
			records := inPhase(runHook(t, t.TempDir(), kind, strings.NewReader(input)), "pre")
			if len(records) != 1 || records[0].ArgsStatus != "" || records[0].ArgsDigest != "sha256:"+c.SHA256 {
				t.Errorf("%s, %s: records %+v, want digest %s", kind, c.Name, records, c.SHA256)
			}
		}
	}
}

// The customer decrypts what the digest covers, with the numbers as sent.
func TestCiphertextHoldsTheDigestedForm(t *testing.T) {
	for args, want := range map[string]string{
		`{"id": 9007199254740993, "a": -0}`:         `{"a":0,"id":9007199254740993}`,
		`{"n":1e309,"s":"\uD800"}`:                  `{"n":1e+309,"s":"\ud800"}`,
		"{\"b\": 1, \"a\": \"\x80\"}":               "{\"b\": 1, \"a\": \"\x80\"}",
		`{"command":"a && b > c","timeout":120000}`: `{"command":"a \u0026\u0026 b \u003e c","timeout":120000}`,
	} {
		run := newEncryptedHookRun(t)
		run.send(callInput("claude", "pre", args, ""))
		if len(run.records) != 1 || run.records[0].ArgsDigest != plainDigest(want) {
			t.Errorf("%s: records %+v, want the digest of %s", args, run.records, want)
			continue
		}
		sealed, err := base64.StdEncoding.DecodeString(run.records[0].ArgsCiphertext)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := age.Decrypt(bytes.NewReader(sealed), run.identity)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(plain); err != nil || string(got) != want {
			t.Errorf("%s decrypts to %s (%v), want %s", args, got, err, want)
		}
	}
}
