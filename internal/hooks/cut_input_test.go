package hooks

import (
	"fmt"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"time"
)

// Property: whatever is cut from the inputs of a Claude Code session, no call
// that ran is recorded as denied, and none that did not run as allowed.

func claudeEvent(name, id string) string {
	return fmt.Sprintf(`{"session_id":"s-1","hook_event_name":%q,"tool_name":"Tool-%s","tool_input":{"a":%q},"tool_use_id":%q}`, name, id, id, id)
}

const claudeStop = `{"session_id":"s-1","hook_event_name":"Stop"}`

func phases(records []permissionEvent) string {
	var out []string
	for _, r := range records {
		out = append(out, r.Phase+":"+r.NativeDecision)
	}
	return strings.Join(out, " ")
}

// TestCutCallThatRanIsNotDenied: the harness ran the call, but one of its two
// inputs does not say which call, or which session, it is about.
func TestCutCallThatRanIsNotDenied(t *testing.T) {
	pre, post := claudeEvent("PreToolUse", "1"), claudeEvent("PostToolUse", "1")
	beforeID := func(s string) string { return s[:strings.Index(s, `,"tool_use_id"`)] }
	idFirst := func(s string) string { return `{"tool_use_id":"1",` + s[1:strings.Index(s, `,"tool_use_id"`)] + `}` }
	sessionLast := func(s string) string { return strings.Replace(idFirst(s), `"session_id":"s-1",`, "", 1) }
	for name, inputs := range map[string][]string{
		"first without its ID":              {beforeID(pre), post},
		"second without its ID":             {pre, beforeID(post)},
		"both without their ID":             {beforeID(pre), beforeID(post)},
		"first cut before its session":      {strings.TrimSuffix(sessionLast(pre), "}"), post},
		"second cut before its session":     {pre, strings.TrimSuffix(sessionLast(post), "}")},
		"session of the second is no text":  {pre, strings.Replace(post, `"s-1"`, `7`, 1)},
		"session of the second is too long": {pre, strings.Replace(post, `"s-1"`, `"`+strings.Repeat("s", maxFieldBytes)+`"`, 1)},
		"ID of the second is no text":       {pre, strings.Replace(post, `"tool_use_id":"1"`, `"tool_use_id":1`, 1)},
		"event of the second is no text":    {pre, strings.Replace(post, `"PostToolUse"`, `7`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			var records []permissionEvent
			for _, in := range append(inputs, claudeStop) {
				records = append(records, runHook(t, dir, "claude", strings.NewReader(in))...)
			}
			got := phases(records)
			if strings.Contains(got, "deny") || strings.Contains(got, "allow") {
				t.Errorf("records %s, want neither deny nor allow", got)
			}
		})
	}
}

// TestStalledWriterLeavesARecord: a harness that stops writing without closing
// the input. The hook does not wait for it, and the call is not denied.
func TestStalledWriterLeavesARecord(t *testing.T) {
	pre, post := claudeEvent("PreToolUse", "1"), claudeEvent("PostToolUse", "1")
	cut := strings.Index(post, `,"tool_use_id"`)
	for _, tc := range []struct{ name, first, second, stalled string }{
		{"first", "", post, pre[:strings.Index(pre, `,"tool_use_id"`)]},
		{"second", pre, "", post[:cut]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			var records []permissionEvent
			if tc.first != "" {
				records = append(records, runHook(t, dir, "claude", strings.NewReader(tc.first))...)
			}
			r, w := io.Pipe()
			release := time.AfterFunc(5*time.Second, func() { _ = w.Close() })
			defer release.Stop()
			defer func() { _ = w.Close() }()
			go func() { _, _ = io.WriteString(w, tc.stalled) }()
			start := time.Now()
			stalled := runHook(t, dir, "claude", r)
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("the hook took %s", took)
			}
			if len(stalled) != 1 || stalled[0].Tool != "Tool-1" {
				t.Errorf("records %+v, want one of the call", stalled)
			}
			records = append(records, stalled...)
			for _, in := range []string{tc.second, claudeStop} {
				if in != "" {
					records = append(records, runHook(t, dir, "claude", strings.NewReader(in))...)
				}
			}
			if got := phases(records); strings.Contains(got, "deny") {
				t.Errorf("records %s, want no deny", got)
			}
		})
	}
}

// cutPlan runs up to three interleaved calls of one session. Inputs have their
// fields in any order and may be cut at any byte.
func cutPlan(t testing.TB, seed uint64, cuts bool) (records []permissionEvent, ran map[string]bool, trace []string) {
	rnd := rand.New(rand.NewPCG(seed, 1))
	dir := t.TempDir()
	send := func(fields ...string) {
		rnd.Shuffle(len(fields), func(i, j int) { fields[i], fields[j] = fields[j], fields[i] })
		in := "{" + strings.Join(fields, ",") + "}"
		if cuts && rnd.IntN(3) == 0 {
			in = in[:rnd.IntN(len(in))]
		}
		got := runHook(t, dir, "claude", strings.NewReader(in))
		records = append(records, got...)
		trace = append(trace, in+"\n      "+phases(got))
	}
	call := func(event, id string) {
		fields := []string{`"session_id":"s-1"`, fmt.Sprintf(`"hook_event_name":%q`, event), fmt.Sprintf(`"tool_name":"Tool-%s"`, id), fmt.Sprintf(`"tool_input":{"a":%q}`, id)}
		if !strings.HasPrefix(event, "Permission") { // Claude Code sends no ID with these
			fields = append(fields, fmt.Sprintf(`"tool_use_id":%q`, id))
		}
		if strings.HasPrefix(event, "Post") {
			fields = append(fields, `"tool_response":{"b":"done"}`)
		}
		send(fields...)
	}
	ran = map[string]bool{}
	var queues [][]string
	for n := range 1 + rnd.IntN(3) {
		id := fmt.Sprint(n + 1)
		events := [][]string{
			{"PreToolUse", "PostToolUse"},
			{"PreToolUse", "PostToolUseFailure"},
			{"PreToolUse", "PermissionRequest", "PostToolUse"},
			{"PreToolUse"},
			{"PreToolUse", "PermissionRequest"},
			{"PreToolUse", "PermissionDenied"},
		}[rnd.IntN(6)]
		ran[id] = strings.HasPrefix(events[len(events)-1], "Post")
		var queue []string
		for _, e := range events {
			queue = append(queue, e+" "+id)
		}
		queues = append(queues, queue)
	}
	for len(queues) > 0 {
		i := rnd.IntN(len(queues))
		event, id, _ := strings.Cut(queues[i][0], " ")
		call(event, id)
		if queues[i] = queues[i][1:]; len(queues[i]) == 0 {
			queues = append(queues[:i], queues[i+1:]...)
		}
	}
	send(`"session_id":"s-1"`, `"hook_event_name":"Stop"`)
	// The last event is whole, so that every call gets closed.
	records = append(records, runHook(t, dir, "claude", strings.NewReader(`{"session_id":"s-1","hook_event_name":"SessionEnd"}`))...)
	trace = append(trace, "SessionEnd\n      "+phases(records))
	return records, ran, trace
}

// callOf returns the ID of the call a record is about, as far as it says.
func callOf(r permissionEvent, ran map[string]bool) string {
	for id := range ran {
		if r.ToolUseID == id || r.Tool == "Tool-"+id || r.ArgsDigest == plainDigest(fmt.Sprintf(`{"a":%q}`, id)) {
			return id
		}
	}
	return ""
}

func checkCutPlan(t testing.TB, seed uint64, cuts bool) {
	t.Helper()
	records, ran, trace := cutPlan(t, seed, cuts)
	fail := func(why string, r permissionEvent) {
		t.Helper()
		t.Fatalf("seed %d: %s: %s:%s of call %q, tool %s\n  %s", seed, why, r.Phase, r.NativeDecision, r.ToolUseID, r.Tool, strings.Join(trace, "\n  "))
	}
	closed := map[string]string{}
	for _, r := range records {
		id := callOf(r, ran)
		switch r.NativeDecision {
		case "deny", "denied":
			if id == "" || ran[id] {
				fail("a call that ran, or an unknown one, is denied", r)
			}
			closed[id] = "denied"
		case "allow", "approved":
			if id == "" || !ran[id] {
				fail("a call that did not run, or an unknown one, is allowed", r)
			}
			closed[id] = "allowed"
		}
	}
	if cuts {
		return
	}
	for id, ran := range ran {
		if want := map[bool]string{true: "allowed", false: "denied"}[ran]; closed[id] != want {
			t.Fatalf("seed %d: call %s is %q, want %s\n  %s", seed, id, closed[id], want, strings.Join(trace, "\n  "))
		}
	}
}

func TestCutInputsNeverDenyACallThatRan(t *testing.T) {
	for seed := range uint64(150) {
		checkCutPlan(t, seed, false)
	}
	start := rand.Uint64()
	for n := range uint64(600) {
		checkCutPlan(t, start+n, true)
	}
}
