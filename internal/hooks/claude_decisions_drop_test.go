package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/statecleanup"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// dropHarness drives the real hook with a recording audit queue.
type dropHarness struct {
	t       *testing.T
	dir     string
	records []string // "phase/native_decision/tool_use_id"
	fail    func(phase string) error
}

func newDropHarness(t *testing.T) *dropHarness {
	return &dropHarness{t: t, dir: t.TempDir(), fail: func(string) error { return nil }}
}

func (h *dropHarness) send(event, session, id, command string) {
	h.t.Helper()
	in := map[string]any{"hook_event_name": event, "session_id": session}
	if event != "Stop" && event != "SessionEnd" {
		in["tool_name"], in["tool_input"] = "Bash", map[string]string{"command": command}
		if id != "" {
			in["tool_use_id"] = id
		}
	}
	data, err := json.Marshal(in)
	if err != nil {
		h.t.Fatal(err)
	}
	var out bytes.Buffer
	code := ReportPermissions([]string{"claude", "--harness", "h"}, bytes.NewReader(data), &out, Config{
		RuntimeStateDir: h.dir,
		AppendAudit: func(record []byte) error {
			var ev expectedAuditStep
			if err := json.Unmarshal(record, &ev); err != nil {
				return err
			}
			if err := h.fail(ev.Phase); err != nil {
				return err
			}
			h.records = append(h.records, ev.Phase+"/"+ev.NativeDecision+"/"+ev.ToolUseID)
			return nil
		},
	})
	if code != 0 {
		h.t.Fatalf("%s: exit code %d", event, code)
	}
}

func (h *dropHarness) state() claudeDecisionState {
	h.t.Helper()
	store, err := OpenClaudeDecisionStore(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	st, err := store.load()
	if err != nil {
		h.t.Fatal(err)
	}
	return st
}

// calls returns the tool_use_ids still stored for session.
func (h *dropHarness) calls(session string) []string {
	ids := []string{}
	if sess := h.state().Sessions[session]; sess != nil {
		for _, c := range sess.Calls {
			ids = append(ids, c.ToolUseID)
		}
	}
	return ids
}

func (h *dropHarness) wantRecords(want ...string) {
	h.t.Helper()
	if got := strings.Join(h.records, " "); got != strings.Join(want, " ") {
		h.t.Errorf("records = %s\nwant      %s", got, strings.Join(want, " "))
	}
}

func TestClaudeFinishedCallsAreDropped(t *testing.T) {
	tests := []struct {
		name   string
		events [][2]string // event, tool_use_id
		want   []string
	}{
		{"executed", [][2]string{{"PreToolUse", "a"}, {"PostToolUse", "a"}},
			[]string{"pre/unknown/a", "decision/allow/a", "post/executed/a"}},
		{"failed", [][2]string{{"PreToolUse", "a"}, {"PostToolUseFailure", "a"}},
			[]string{"pre/unknown/a", "decision/allow/a", "post/executed/a"}},
		{"asked, approved", [][2]string{{"PreToolUse", "a"}, {"PermissionRequest", ""}, {"PostToolUse", "a"}},
			[]string{"pre/unknown/a", "decision/ask/a", "permission_reply/approved/a", "post/executed/a"}},
		{"denied", [][2]string{{"PreToolUse", "a"}, {"PermissionDenied", ""}},
			[]string{"pre/unknown/a", "decision/deny/a"}},
		{"closed at stop", [][2]string{{"PreToolUse", "a"}, {"Stop", ""}},
			[]string{"pre/unknown/a", "decision/deny/a"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newDropHarness(t)
			for _, e := range tt.events {
				h.send(e[0], "s", e[1], "ls")
			}
			h.wantRecords(tt.want...)
			// A session without calls is not kept either: the stale sweep
			// would delete it, and with it a call added in between.
			if _, ok := h.state().Sessions["s"]; ok {
				t.Errorf("the finished call is still stored: %v", h.calls("s"))
			}
		})
	}
}

// TestClaudeLateEventsForADroppedCall: a late event writes the records it
// wrote when finished calls were kept.
func TestClaudeLateEventsForADroppedCall(t *testing.T) {
	h := newDropHarness(t)
	h.send("PreToolUse", "s", "a", "ls")
	h.send("PostToolUse", "s", "a", "ls")
	h.records = nil
	h.send("PostToolUse", "s", "a", "ls")
	h.send("PermissionRequest", "s", "", "ls")
	h.send("PermissionDenied", "s", "", "ls")
	h.send("Stop", "s", "", "")
	h.send("SessionEnd", "s", "", "")
	h.wantRecords("post/executed/a")

	h = newDropHarness(t)
	h.send("PreToolUse", "s", "a", "ls")
	h.send("Stop", "s", "", "")
	h.records = nil
	h.send("PostToolUse", "s", "a", "ls")
	h.wantRecords("post/executed/a")
}

// TestClaudeCallStaysWhenItsRecordIsNotQueued covers a full or unwritable
// queue: the call is dropped only once every record of it is queued.
func TestClaudeCallStaysWhenItsRecordIsNotQueued(t *testing.T) {
	for _, tt := range []struct{ failing, last string }{
		{"decision", "PostToolUse"}, {"post", "PostToolUse"},
		{"decision", "PermissionDenied"}, {"decision", "Stop"},
	} {
		t.Run(tt.failing+" at "+tt.last, func(t *testing.T) {
			h := newDropHarness(t)
			h.send("PreToolUse", "s", "a", "ls")
			h.fail = func(phase string) error {
				if phase == tt.failing {
					return errors.New("queue full")
				}
				return nil
			}
			h.send(tt.last, "s", "a", "ls")
			if got := h.calls("s"); len(got) != 1 || got[0] != "a" {
				t.Errorf("stored calls = %v, want [a]", got)
			}
		})
	}
}

// TestClaudeCrashBeforeTheDrop: the process dies after the decision is
// queued. The call stays, and Stop does not write a second, opposite one.
func TestClaudeCrashBeforeTheDrop(t *testing.T) {
	h := newDropHarness(t)
	h.send("PreToolUse", "s", "a", "ls")
	h.fail = func(phase string) error {
		if phase == "post" {
			panic("killed")
		}
		return nil
	}
	func() {
		defer func() { _ = recover() }()
		h.send("PostToolUse", "s", "a", "ls")
	}()
	if got := h.calls("s"); len(got) != 1 {
		t.Fatalf("stored calls = %v, want the interrupted one", got)
	}
	h.fail = func(string) error { return nil }
	h.send("Stop", "s", "", "")
	h.wantRecords("pre/unknown/a", "decision/allow/a")
}

// TestClaudeDropShiftsNoOtherCall: another hook drops a call between the find
// and the update of this one, so an update by position would hit a neighbour.
func TestClaudeDropShiftsNoOtherCall(t *testing.T) {
	store, err := OpenClaudeDecisionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range []string{"a", "b", "c"} {
		if err := store.Add("s", pendingCall{ToolUseID: id, ToolName: "shell", ArgsDigest: id, CreatedAt: now().Add(time.Duration(i))}); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := store.FindByToolUseID("s", "a")
	b, _ := store.FindOldestPending("s", "shell", "b")
	if err := store.Drop("s", *a); err != nil {
		t.Fatal(err)
	}
	if err := store.MarkAsked("s", *b); err != nil {
		t.Fatal(err)
	}
	st, err := store.load()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range st.Sessions["s"].Calls {
		if c.Asked != (c.ToolUseID == "b") {
			t.Errorf("call %s asked = %v", c.ToolUseID, c.Asked)
		}
	}
}

func now() time.Time { return time.Now().UTC() }

// TestClaudeActiveSessionIsNotStale: a session in use keeps its one open call
// although every newer call was dropped.
func TestClaudeActiveSessionIsNotStale(t *testing.T) {
	store, err := OpenClaudeDecisionStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	recent := pendingCall{ToolUseID: "recent", CreatedAt: now()}
	for _, c := range []pendingCall{{ToolUseID: "open", CreatedAt: now().Add(-30 * time.Hour)}, recent} {
		if err := store.Add("s", c); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.Drop("s", recent); err != nil {
		t.Fatal(err)
	}
	if ids, err := store.StaleSessionIDs(24 * time.Hour); err != nil || len(ids) != 0 {
		t.Errorf("stale = %v, %v; the session was used just now", ids, err)
	}
	if ids, err := store.StaleSessionIDs(0); err != nil || len(ids) != 1 {
		t.Errorf("stale after its last use = %v, %v; want the session", ids, err)
	}
}

// TestCleanerBesideRunningHooks runs hooks against the real audit queue while
// the cleaner sweeps the same directory.
func TestCleanerBesideRunningHooks(t *testing.T) {
	dir := t.TempDir()
	leftover := filepath.Join(dir, "claude-decisions.tmp-77")
	if err := os.WriteFile(leftover, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(leftover, old, old); err != nil {
		t.Fatal(err)
	}
	stop := statecleanup.Start(t.Context(), dir)
	cfg := Config{RuntimeStateDir: dir, AppendAudit: SpoolAppender("", dir, 0)}
	const sessions, calls = 4, 5
	var wg sync.WaitGroup
	for s := range sessions {
		wg.Go(func() {
			for c := range calls {
				// Start sweeps at once, so a sweep runs beside each call.
				stop := statecleanup.Start(t.Context(), dir)
				for _, event := range []string{"PreToolUse", "PostToolUse"} {
					in := fmt.Sprintf(`{"hook_event_name":%q,"session_id":"s%d","tool_use_id":"c%d","tool_name":"Bash","tool_input":{"command":"ls"}}`, event, s, c)
					ReportPermissions([]string{"claude", "--harness", "h"}, strings.NewReader(in), &bytes.Buffer{}, cfg)
				}
				stop()
			}
		})
	}
	wg.Wait()
	stop()
	queue, err := os.ReadFile(keiruntime.HarnessAuditPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := bytes.Count(queue, []byte("\n")), sessions*calls*3; got != want {
		t.Errorf("%d records queued, want %d", got, want)
	}
	state, err := os.ReadFile(filepath.Join(dir, claudeDecisionFile))
	if err != nil || string(state) != `{"sessions":{}}` {
		t.Errorf("state = %s, %v", state, err)
	}
	if _, err := os.Stat(leftover); !os.IsNotExist(err) {
		t.Errorf("the old temp file is still there: %v", err)
	}
}
