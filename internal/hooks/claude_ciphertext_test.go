package hooks

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
)

// encryptedHookRun replays hook events, each as its own process would see
// them, against an organization with one audit key.
type encryptedHookRun struct {
	t        *testing.T
	identity *age.X25519Identity
	cfg      Config
	records  []permissionEvent
}

func newEncryptedHookRun(t *testing.T) *encryptedHookRun {
	t.Helper()
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"recipients": []auditcrypto.Recipient{{KeyID: "k1", PublicKey: identity.Recipient().String(), Kind: "customer"}},
			"expires_at": "2099-01-01T00:00:00Z",
		})
	}))
	t.Cleanup(srv.Close)
	run := &encryptedHookRun{t: t, identity: identity}
	run.cfg = Config{
		RuntimeStateDir: t.TempDir(),
		AuditCrypto:     auditcrypto.NewProvider(srv.URL, "test-token"),
		AppendAudit: func(record []byte) error {
			var ev permissionEvent
			if err := json.Unmarshal(record, &ev); err != nil {
				return err
			}
			run.records = append(run.records, ev)
			return nil
		},
	}
	return run
}

func (r *encryptedHookRun) send(event string) {
	r.t.Helper()
	var stdout bytes.Buffer
	if code := ReportPermissions([]string{"claude", "--harness", "h-test"}, strings.NewReader(event), &stdout, r.cfg); code != 0 {
		r.t.Fatalf("exit = %d for %s", code, event)
	}
}

func (r *encryptedHookRun) state() string {
	r.t.Helper()
	data, err := os.ReadFile(filepath.Join(r.cfg.RuntimeStateDir, claudeDecisionFile))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(data)
}

// A call that never ran is closed by a later Stop or SessionEnd event, which
// carries no tool input. The closing record must hold the closed call's own
// arguments: a denied command is the one a customer most needs to read.
func TestClaudeClosingRecordKeepsTheCallsCiphertext(t *testing.T) {
	const (
		pre  = `{"tool_name":"Bash","tool_input":{"command":"ls private-marker"},"session_id":"s1","tool_use_id":"tu1","hook_event_name":"PreToolUse"}`
		ask  = `{"tool_name":"Bash","tool_input":{"command":"ls private-marker"},"session_id":"s1","hook_event_name":"PermissionRequest"}`
		stop = `{"session_id":"s1","hook_event_name":"Stop"}`
		end  = `{"session_id":"s1","hook_event_name":"SessionEnd"}`
	)
	for name, tc := range map[string]struct {
		events          []string
		phase, decision string
	}{
		"denied, closed by Stop":              {[]string{pre, stop}, "decision", "deny"},
		"denied, closed by SessionEnd":        {[]string{pre, end}, "decision", "deny"},
		"asked then never ran, by SessionEnd": {[]string{pre, ask, end}, "permission_reply", "denied"},
	} {
		t.Run(name, func(t *testing.T) {
			run := newEncryptedHookRun(t)
			for i, ev := range tc.events {
				run.send(ev)
				if i == 0 && strings.Contains(run.state(), "private-marker") {
					t.Fatalf("state file holds the command in plaintext: %s", run.state())
				}
			}
			closing := run.records[len(run.records)-1]
			if closing.Phase != tc.phase || closing.NativeDecision != tc.decision || closing.ToolUseID != "tu1" {
				t.Fatalf("last record = %s/%s for %s", closing.Phase, closing.NativeDecision, closing.ToolUseID)
			}
			if !slices.Equal(closing.RecipientKeyIDs, []string{"k1"}) {
				t.Fatalf("recipient_key_ids = %v, want [k1]", closing.RecipientKeyIDs)
			}
			plain, err := auditcrypto.Decrypt(closing.ArgsCiphertext, run.identity)
			if err != nil || string(plain) != `{"command":"ls private-marker"}` {
				t.Fatalf("decrypted %q, err %v", plain, err)
			}
		})
	}
}

// The state file is rewritten on every hook call and keeps a session's calls
// until it ends, so a decided call must not keep its ciphertext there: a file
// write's arguments can be large.
func TestClaudeDecidedCallDropsStoredCiphertext(t *testing.T) {
	const call = `{"tool_name":"Bash","tool_input":{"command":"ls"},"session_id":"s1","tool_use_id":"tu1","hook_event_name":`
	for name, decided := range map[string]string{
		"ran":    call + `"PostToolUse"}`,
		"denied": call + `"PermissionDenied"}`,
		"closed": `{"session_id":"s1","hook_event_name":"Stop"}`,
	} {
		t.Run(name, func(t *testing.T) {
			run := newEncryptedHookRun(t)
			run.send(call + `"PreToolUse"}`)
			if !strings.Contains(run.state(), "args_ciphertext") {
				t.Fatal("an open call has no stored ciphertext")
			}
			run.send(decided)
			if state := run.state(); strings.Contains(state, "args_ciphertext") || strings.Contains(state, "recipient_key_ids") {
				t.Fatalf("decided call keeps its ciphertext: %s", state)
			}
		})
	}
}
