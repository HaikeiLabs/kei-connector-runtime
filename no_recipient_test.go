package connectorruntime

import (
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/hooks"
)

// TestHookRecordWithoutACustomerKeyIsCounted runs a real hook and a real drain
// against a control plane with and without a customer key.
func TestHookRecordWithoutACustomerKeyIsCounted(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	key := func(kind string) auditcrypto.Recipient {
		return auditcrypto.Recipient{KeyID: kind + "-1", PublicKey: identity.Recipient().String(), Kind: kind}
	}
	for name, tc := range map[string]struct {
		recipients []auditcrypto.Recipient
		want       int
	}{
		"no key":       {nil, 1},
		"escrow only":  {[]auditcrypto.Recipient{key("escrow")}, 1},
		"customer key": {[]auditcrypto.Recipient{key("customer")}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			plane := httptest.NewServer(&recordingPlane{evidence: newEvidence(), recipients: tc.recipients})
			defer plane.Close()
			dir := drainEnv(t, plane.URL)
			keys := auditcrypto.NewProvider(plane.URL, "kh_live_installation-a")
			keys.SetEscrowEnabled(true)
			cfg := hooks.Config{RuntimeStateDir: dir, AppendAudit: hooks.SpoolAppender("", dir, 0), AuditCrypto: keys}
			event := `{"hook_event_name":"PreToolUse","session_id":"s","tool_use_id":"t","tool_name":"Bash","tool_input":{"command":"date"}}`
			if code := hooks.Run([]string{"claude"}, strings.NewReader(event), io.Discard, io.Discard, cfg); code != 0 {
				t.Fatalf("hook exit %d", code)
			}
			code, out, _ := drain()
			wantDrain(t, code, out, 0, "0 records left")
			data, err := os.ReadFile(filepath.Join(dir, "audit", "harness-tool.jsonl.state"))
			if err != nil {
				t.Fatal(err)
			}
			var st struct {
				NoRecipient int `json:"no_recipient"`
			}
			if err := json.Unmarshal(data, &st); err != nil || st.NoRecipient != tc.want {
				t.Errorf("counted %d, %v, want %d", st.NoRecipient, err, tc.want)
			}
		})
	}
}
