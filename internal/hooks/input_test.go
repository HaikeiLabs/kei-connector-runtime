package hooks

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Property: a call that reaches the hook leaves a record, whatever its input
// looks like. Input that cannot be read in full is marked, never dropped.

var hookKinds = []string{"claude", "codex", "opencode", "cursor", "pi"}

// callInput writes one hook payload the way the harness kind sends it. args
// and extra are raw JSON; extra ends with a comma or is empty.
func callInput(kind, phase, args, extra string) string {
	head := `"phase":"` + phase + `",`
	if kind == "claude" || kind == "codex" {
		head = `"hook_event_name":"` + map[string]string{"pre": "PreToolUse", "post": "PostToolUse"}[phase] + `",`
	}
	return `{"session_id":"s-1",` + head + extra + `"tool_name":"Write","tool_input":` + args + `,"tool_use_id":"tu-1"}`
}

// runHook runs one hook and returns its records.
func runHook(t testing.TB, stateDir, kind string, input io.Reader) []permissionEvent {
	t.Helper()
	var records []permissionEvent
	cfg := Config{RuntimeStateDir: stateDir, AppendAudit: func(b []byte) error {
		var ev permissionEvent
		if err := json.Unmarshal(b, &ev); err != nil {
			t.Fatalf("record is not JSON: %v", err)
		}
		records = append(records, ev)
		return nil
	}}
	var out bytes.Buffer
	if code := Run([]string{kind, "--session", ""}, input, &out, &out, cfg); code != 0 || out.Len() != 0 {
		t.Fatalf("%s hook: exit %d, output %q; want 0 and none", kind, code, out.String())
	}
	return records
}

func inPhase(records []permissionEvent, phase string) []permissionEvent {
	var out []permissionEvent
	for _, r := range records {
		if r.Phase == phase {
			out = append(out, r)
		}
	}
	return out
}

func plainDigest(b string) string {
	sum := sha256.Sum256([]byte(b))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestEveryCallLeavesARecord(t *testing.T) {
	const args = `{"b":1,"a":"x"}`
	const canonical = `{"a":"x","b":1}`
	deep := strings.Repeat("[", 10_001) + strings.Repeat("]", 10_001)
	large := `{"text":"` + strings.Repeat("x", 1_200_000) + `"}`
	tooLarge := `{"text":"` + strings.Repeat("x", maxArgsBytes) + `"}`
	call := func(args, extra string) func(kind, phase string) string {
		return func(kind, phase string) string { return callInput(kind, phase, args, extra) }
	}
	for _, tc := range []struct {
		name   string
		input  func(kind, phase string) string
		status string
		tool   string
		// digestOf is what the digest covers; empty means the whole input.
		digestOf string
		noID     bool
	}{
		{name: "plain", input: call(args, ""), tool: "Write", digestOf: canonical},
		{name: "number beyond float64", input: call(`{"n":1e309}`, ""), tool: "Write", digestOf: `{"n":1e+309}`},
		{name: "duplicate key, first beyond float64", input: call(`{"n":1e309,"n":1}`, ""), tool: "Write", digestOf: `{"n":1}`},
		{name: "exponent over the limit", input: call(`{"b":1, "a":1e`+strings.Repeat("9", 101)+`}`, ""), tool: "Write", digestOf: `{"b":1, "a":1e` + strings.Repeat("9", 101) + `}`},
		{name: "not UTF-8", input: call("{\"b\":1, \"a\":\"\x80\"}", ""), tool: "Write", digestOf: "{\"b\":1, \"a\":\"\x80\"}"},
		{name: "not UTF-8, white space around it", input: call(" \"\xea\" \n", ""), tool: "Write", digestOf: "\"\xea\""},
		// Arguments that are not readable JSON.
		{name: "nested too deeply", input: call(deep, ""), status: "input_unreadable", tool: "Write", digestOf: deep},
		{name: "NaN", input: call(`{"n":NaN}`, ""), status: "input_unreadable", tool: "Write", digestOf: `{"n":NaN}`},
		{name: "NaN alone", input: call(`NaN`, ""), status: "input_unreadable", tool: "Write", digestOf: `NaN`},
		{name: "raw control character", input: call("{\"s\":\"a\x01b\"}", ""), status: "input_unreadable", tool: "Write", digestOf: "{\"s\":\"a\x01b\"}"},
		// Size.
		{name: "arguments over 1 MiB", input: call(large, ""), tool: "Write", digestOf: large},
		{name: "arguments too large to hold", input: call(tooLarge, ""), status: "input_too_large", tool: "Write", digestOf: tooLarge},
		{name: "large result", input: call(args, `"tool_response":`+large+`,`), tool: "Write", digestOf: canonical},
		{name: "deep result", input: call(args, `"tool_response":`+deep+`,`), tool: "Write", digestOf: canonical},
		{name: "large error", input: call(args, `"error":"`+strings.Repeat("e", 1_200_000)+`",`), tool: "Write", digestOf: canonical},
		// Fields beside the arguments do not cost the record its arguments.
		{name: "result with a number out of range", input: call(args, `"tool_response":1e309,`), tool: "Write", digestOf: canonical},
		{name: "cwd is a number", input: call(args, `"cwd":7,`), tool: "Write", digestOf: canonical},
		{name: "duration is a fraction", input: call(args, `"duration_ms":1.5,`), tool: "Write", digestOf: canonical},
		{name: "error is an object", input: call(args, `"error":{"message":"m"},`), tool: "Write", digestOf: canonical},
		{name: "byte order mark", input: func(k, p string) string { return "\ufeff" + callInput(k, p, args, "") }, tool: "Write", digestOf: canonical},
		// The tool is not readable.
		{name: "tool name is a number", input: func(k, p string) string {
			return strings.Replace(callInput(k, p, args, ""), `"Write"`, `7`, 1)
		}, status: "input_unreadable", tool: "unknown", digestOf: args},
		{name: "tool name is missing", input: func(k, p string) string {
			return strings.Replace(callInput(k, p, args, ""), `"tool_name":"Write",`, ``, 1)
		}, status: "input_unreadable", tool: "unknown", digestOf: args},
		// The input ends early.
		{name: "cut inside the arguments", input: func(k, p string) string {
			in := callInput(k, p, args, "")
			return in[:strings.Index(in, `"a":"x"`)]
		}, status: "input_unreadable", tool: "Write", noID: true},
	} {
		for _, kind := range hookKinds {
			for _, phase := range []string{"pre", "post"} {
				t.Run(tc.name+"/"+kind+"/"+phase, func(t *testing.T) {
					input := tc.input(kind, phase)
					records := inPhase(runHook(t, t.TempDir(), kind, strings.NewReader(input)), phase)
					if len(records) != 1 {
						t.Fatalf("%d %s records, want 1", len(records), phase)
					}
					covered := tc.digestOf
					if covered == "" {
						covered = input
					}
					id := "tu-1"
					if tc.noID {
						id = ""
					}
					r := records[0]
					got := fmt.Sprintf("kind=%s tool=%s status=%q session=%s id=%q digest=%s", r.HarnessKind, r.Tool, r.ArgsStatus, r.HarnessSessionID, r.ToolUseID, r.ArgsDigest)
					want := fmt.Sprintf("kind=%s tool=%s status=%q session=%s id=%q digest=%s", kind, tc.tool, tc.status, "s-1", id, plainDigest(covered))
					if got != want {
						t.Errorf("record\n got %s\nwant %s", got, want)
					}
				})
			}
		}
	}
}

// Input with nothing readable in it still says that a call happened.
func TestUnreadableInputLeavesARecord(t *testing.T) {
	for _, input := range []string{"", "{", "[]", "null", "not json", "{}", `{"session_id":"s-1"}`} {
		for _, kind := range hookKinds {
			records := runHook(t, t.TempDir(), kind, strings.NewReader(input))
			if len(records) != 1 {
				t.Errorf("%s, input %q: %d records, want 1", kind, input, len(records))
				continue
			}
			r := records[0]
			if r.Tool != "unknown" || r.ArgsStatus != "input_unreadable" || r.NativeDecision != "unknown" || r.ArgsDigest != plainDigest(input) || r.HarnessKind != kind {
				t.Errorf("%s, input %q: record %+v", kind, input, r)
			}
		}
	}
}

// An event that is not a tool call gets no record of one.
func TestEventsWithoutACallLeaveNoRecord(t *testing.T) {
	for _, event := range []string{"Stop", "SessionStart", "SessionEnd", "SubagentStop", "Notification", "UserPromptSubmit", "PreCompact"} {
		for _, kind := range hookKinds {
			for _, input := range []string{
				`{"session_id":"s-1","hook_event_name":"` + event + `","prompt":"p"}`,
				`{"session_id":"s-1","hook_event_name":"` + event + `","prompt":"cut`,
			} {
				if records := runHook(t, t.TempDir(), kind, strings.NewReader(input)); len(records) != 0 {
					t.Errorf("%s %s: records %+v, want none", kind, input, records)
				}
			}
		}
	}
}

// A failed call's markers are at the start of its error text, so they are read
// from an error of any size.
func TestLargeErrorKeepsTheExitCode(t *testing.T) {
	input := `{"session_id":"s-1","hook_event_name":"PostToolUseFailure","tool_name":"Bash","tool_input":{"command":"make"},"tool_use_id":"tu-1","duration_ms":7,"error":"Exit code 2\n` + strings.Repeat(`\u00e9`, 400_000) + `"}`
	posts := inPhase(runHook(t, t.TempDir(), "claude", strings.NewReader(input)), "post")
	if len(posts) != 1 || !posts[0].Failed || posts[0].Result == nil || posts[0].Result.ExitCode == nil || *posts[0].Result.ExitCode != 2 {
		t.Fatalf("post records %+v, want one with exit code 2", posts)
	}
}

// repeated yields head, then n bytes of fill, then tail.
func repeated(head string, fill byte, n int64, tail string) io.Reader {
	return io.MultiReader(strings.NewReader(head), io.LimitReader(fillReader(fill), n), strings.NewReader(tail))
}

type fillReader byte

func (f fillReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(f)
	}
	return len(p), nil
}

// The memory a hook uses does not grow with the tool's result or with
// arguments that are too large to hold.
func TestHookInputMemoryIsBounded(t *testing.T) {
	const size = 128 << 20
	for name, input := range map[string]io.Reader{
		"result":    repeated(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"Edit","tool_input":{},"tool_response":"`, 'x', size, `","tool_use_id":"tu"}`),
		"arguments": repeated(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"Edit","tool_input":{"a":"`, 'x', size, `"},"tool_use_id":"tu"}`),
		"nesting":   repeated(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"Edit","tool_response":`, '[', size, ``),
		"tool name": repeated(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"`, 'x', size, `","tool_input":{},"tool_use_id":"tu"}`),
		"field":     repeated(`{"hook_event_name":"PostToolUse","session_id":"s","tool_name":"Edit","tool_input":{},"`, 'x', size, `":1,"tool_use_id":"tu"}`),
	} {
		t.Run(name, func(t *testing.T) {
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			records := inPhase(runHook(t, t.TempDir(), "claude", input), "post")
			runtime.ReadMemStats(&after)
			if len(records) != 1 {
				t.Fatalf("%d post records, want 1", len(records))
			}
			// All allocations count, so a buffer that grew to its limit counts
			// several times.
			if used := after.TotalAlloc - before.TotalAlloc; used > 8*maxArgsBytes {
				t.Errorf("allocated %d MiB for %d MiB of input", used>>20, size>>20)
			}
		})
	}
}

// slowReader gives its head, then one byte at a time without end.
type slowReader struct{ head io.Reader }

func (s slowReader) Read(p []byte) (int, error) {
	if n, err := s.head.Read(p); err == nil {
		return n, nil
	}
	time.Sleep(time.Millisecond)
	p[0] = 'x'
	return 1, nil
}

// Input that does not end is given up on in time for the record to be written
// before the harness stops waiting for the hook.
func TestHookStopsReadingEndlessInput(t *testing.T) {
	head := strings.NewReader(`{"hook_event_name":"PreToolUse","session_id":"s-1","tool_name":"Edit","tool_input":{"a":"`)
	start := time.Now()
	records := runHook(t, t.TempDir(), "claude", slowReader{head})
	// Harnesses stop a hook after 5 seconds, and up to 3 can go to fetching the
	// audit keys.
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the hook took %s", took)
	}
	if len(records) != 1 || records[0].Tool != "Edit" || records[0].ArgsStatus != "input_unreadable" {
		t.Fatalf("records %+v, want one marked record of Edit", records)
	}
}

// Session end closes the calls that are still open. Claude Code sends nothing
// for a call that a rule denied, so a call that was neither asked about nor run
// is recorded as denied. That does not hold after an after-call event that
// could not be matched to its call: then the record says "unknown".
func TestSessionEndDoesNotDenyALostCall(t *testing.T) {
	event := func(name, id, rest string) string {
		return `{"session_id":"s-1","hook_event_name":"` + name + `","tool_name":"Write","tool_input":{"a":"` + id + `"}` + rest + `,"tool_use_id":"` + id + `"}`
	}
	pre, ask := event("PreToolUse", "tu-1", ""), `{"session_id":"s-1","hook_event_name":"PermissionRequest","tool_name":"Write","tool_input":{"a":"tu-1"}}`
	post := event("PostToolUse", "tu-1", `,"tool_response":"done"`)
	cut := post[:strings.Index(post, `,"tool_use_id"`)]
	for _, end := range []string{"Stop", "SessionEnd"} {
		stop := `{"session_id":"s-1","hook_event_name":"` + end + `"}`
		for _, tc := range []struct {
			name   string
			events []string
			want   string
		}{
			{"never ran", []string{pre, stop}, "pre:unknown decision:deny"},
			{"asked, never ran", []string{pre, ask, stop}, "pre:unknown decision:ask permission_reply:denied"},
			{"after-call event names no call", []string{pre, cut, stop}, "pre:unknown post:executed decision:unknown"},
			{"asked, after-call event names no call", []string{pre, ask, cut, stop}, "pre:unknown decision:ask post:executed permission_reply:unknown"},
			{"event cannot be read at all", []string{pre, "{", stop}, "pre:unknown pre:unknown decision:unknown"},
			{"lost event before the call", []string{cut, pre, stop}, "post:executed pre:unknown decision:deny"},
			{"large result", []string{pre, event("PostToolUse", "tu-1", `,"tool_response":"`+strings.Repeat("x", 1_200_000)+`"`), stop}, "pre:unknown decision:allow post:executed"},
			{"unreadable arguments, readable call", []string{pre, strings.Replace(post, `"tu-1"}`, `"tu-1","n":1e309}`, 1), stop}, "pre:unknown decision:allow post:executed"},
			{"cut end event", []string{pre, stop[:len(stop)-1]}, "pre:unknown decision:deny"},
		} {
			t.Run(end+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				var got []string
				for _, input := range tc.events {
					for _, r := range runHook(t, dir, "claude", strings.NewReader(input)) {
						got = append(got, r.Phase+":"+r.NativeDecision)
					}
				}
				if s := strings.Join(got, " "); s != tc.want {
					t.Errorf("records\n got %s\nwant %s", s, tc.want)
				}
			})
		}
	}
}

// A lost event of one session does not change what is known about another.
func TestLostCallOfAnotherSession(t *testing.T) {
	dir := t.TempDir()
	for _, in := range []string{
		`{"session_id":"s-2","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{},"tool_use_id":"tu-2"}`,
		`{"session_id":"s-1","hook_event_name":"PostToolUse","tool_name":"Write","tool_input":{`,
	} {
		runHook(t, dir, "claude", strings.NewReader(in))
	}
	records := runHook(t, dir, "claude", strings.NewReader(`{"session_id":"s-2","hook_event_name":"Stop"}`))
	if len(records) != 1 || records[0].NativeDecision != "deny" {
		t.Fatalf("records %+v, want one deny", records)
	}
}

// The closing record of a call says the same about its arguments as the first.
func TestClosingRecordKeepsTheMark(t *testing.T) {
	dir := t.TempDir()
	runHook(t, dir, "claude", strings.NewReader(callInput("claude", "pre", `{"n":NaN}`, "")))
	records := runHook(t, dir, "claude", strings.NewReader(`{"session_id":"s-1","hook_event_name":"Stop"}`))
	if len(records) != 1 || records[0].ArgsStatus != "input_unreadable" || records[0].ArgsDigest != plainDigest(`{"n":NaN}`) {
		t.Fatalf("records %+v, want one with the mark and digest of the call", records)
	}
}

// A ciphertext that would not fit in a request to the catalog is in the call's
// first record, but not in the state file that every hook call rewrites.
func TestLargeCiphertextIsNotKeptWithTheOpenCall(t *testing.T) {
	run := newEncryptedHookRun(t)
	run.send(callInput("claude", "pre", `{"text":"`+strings.Repeat("x", maxPendingCiphertext)+`"}`, ""))
	if len(run.records) != 1 || run.records[0].ArgsCiphertext == "" || run.records[0].ArgsStatus != "" {
		t.Fatalf("the first record has no ciphertext, or a mark")
	}
	if size := len(run.state()); size > 4096 {
		t.Errorf("the state file has %d bytes", size)
	}
	run.send(`{"session_id":"s-1","hook_event_name":"Stop"}`)
	if closing := run.records[len(run.records)-1]; closing.Phase != "decision" || closing.ArgsCiphertext != "" || closing.ArgsStatus != "ciphertext_too_large" || closing.ArgsDigest != run.records[0].ArgsDigest {
		t.Errorf("closing record: phase %s, status %q, ciphertext of %d bytes", closing.Phase, closing.ArgsStatus, len(closing.ArgsCiphertext))
	}
}

// The permission request of a call whose arguments cannot be read is matched
// to it, because both carry the same argument bytes.
func TestPermissionRequestMatchesUnreadableArguments(t *testing.T) {
	dir := t.TempDir()
	runHook(t, dir, "claude", strings.NewReader(callInput("claude", "pre", `{"n":NaN}`, "")))
	records := runHook(t, dir, "claude", strings.NewReader(`{"session_id":"s-1","hook_event_name":"PermissionRequest","tool_name":"Write","tool_input":{"n":NaN}}`))
	if len(records) != 1 || records[0].NativeDecision != "ask" || records[0].ToolUseID != "tu-1" {
		t.Fatalf("records %+v, want the ask of tu-1", records)
	}
}

// otherEvent reports whether malformed bytes could turn a payload into another
// event, by naming the event field again.
func otherEvent(b []byte) bool {
	return bytes.Contains(bytes.ToLower(b), []byte("event")) || bytes.Contains(b, []byte(`\u`))
}

// FuzzCallLeavesARecord puts any bytes where the arguments and the result go.
func FuzzCallLeavesARecord(f *testing.F) {
	for i, s := range []string{`{}`, `{"n":1e309}`, `NaN`, `"`, `}`, `{"a":[`, `[[[]]]`, `"\`, "\x00", `1,"tool_name":7`, `{"a":"\ud800"}`, `,`, ``} {
		f.Add([]byte(s), []byte(`"r"`), uint8(i))
		f.Add([]byte(`{}`), []byte(s), uint8(i))
	}
	f.Add([]byte("\"\xea\" "), []byte(`""`), uint8(2)) // found by the nightly run
	f.Fuzz(func(t *testing.T, args, result []byte, pick uint8) {
		kind, phase := hookKinds[int(pick)%len(hookKinds)], []string{"pre", "post"}[int(pick)/len(hookKinds)%2]
		input := callInput(kind, phase, string(args), `"tool_response":`+string(result)+`,`)
		records := runHook(t, "", kind, strings.NewReader(input)) // no state directory: much faster
		valid := json.Valid(args) && json.Valid(result)
		if !valid && (otherEvent(args) || otherEvent(result)) {
			return
		}
		if len(records) == 0 {
			t.Fatalf("no record for %q", input)
		}
		for _, r := range records {
			if r.HarnessKind != kind || r.Tool == "" || r.ArgsDigest == "" || r.NativeDecision == "" || r.Phase == "" {
				t.Fatalf("incomplete record %+v for %q", r, input)
			}
		}
		if !valid {
			return
		}
		same := inPhase(records, phase)
		if len(same) != 1 || same[0].Tool != "Write" || same[0].ToolUseID != "tu-1" {
			t.Fatalf("records %+v for %q", records, input)
		}
		// White space around a value is not part of it. That matters for
		// arguments that are digested as sent.
		value := bytes.Trim(args, " \t\r\n")
		if canonical := CanonicalJSON(value); canonical == nil {
			if same[0].ArgsStatus != argsUnreadable {
				t.Fatalf("status %q for %q", same[0].ArgsStatus, input)
			}
		} else if same[0].ArgsStatus != "" || same[0].ArgsDigest != plainDigest(string(canonical)) {
			t.Fatalf("status %q, digest %s for %q", same[0].ArgsStatus, same[0].ArgsDigest, input)
		}
	})
}

// FuzzHookInputLeavesARecord gives the hook any bytes at all. Go's own decoder
// is the second reading of a payload that is valid.
func FuzzHookInputLeavesARecord(f *testing.F) {
	for i, s := range []string{``, `{`, `{}`, `null`, "\ufeff{}", `{"tool_name":"A","tool_input":{"a":1}}`, `{"hook_event_name":"Stop"}`,
		`{"Tool_Name":"A","TOOL_INPUT":[1]}`, `{"tool_name":"A"} x`, `{"tool_name":"A","tool_name":"B"}`, `{"tool_name":null}`, `{"a":{]}}`} {
		f.Add([]byte(s), uint8(i))
	}
	f.Fuzz(func(t *testing.T, input []byte, pick uint8) {
		kind := hookKinds[int(pick)%len(hookKinds)]
		records := runHook(t, "", kind, bytes.NewReader(input))
		var want struct {
			ToolName  string          `json:"tool_name"`
			ToolInput json.RawMessage `json:"tool_input"`
			Event     string          `json:"hook_event_name"`
			ToolUseID string          `json:"tool_use_id"`
		}
		if json.Unmarshal(input, &want) != nil {
			if len(records) == 0 && !otherEvent(input) {
				t.Fatalf("no record for %q", input)
			}
			return
		}
		if want.ToolName == "" || want.Event != "" {
			return // the tables above cover these
		}
		if len(records) != 1 || records[0].ToolUseID != want.ToolUseID {
			t.Fatalf("records %+v for %q", records, input)
		}
		if tool, _ := reportedTool(want.ToolName, want.ToolInput); records[0].Tool != tool {
			t.Fatalf("tool %q, want %q for %q", records[0].Tool, tool, input)
		}
	})
}
