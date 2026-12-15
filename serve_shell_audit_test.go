package connectorruntime

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// authorizeShellAndShip sends one shell authorize over the socket handler and
// ships the spool. It returns the spool, the flush body, and the response.
func authorizeShellAndShip(t *testing.T, recipients []auditcrypto.Recipient, command string) (spool, shipped, response string) {
	t.Helper()
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/runtime/audit-encryption-recipients":
			_ = json.NewEncoder(w).Encode(map[string]any{"recipients": recipients, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)})
		case "/api/v1/runtime/audit:flush":
			body, _ := io.ReadAll(r.Body)
			shipped = string(body)
			_, _ = io.WriteString(w, `{"upserted":1,"received":1,"skipped":0}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(controlPlane.Close)
	stateDir := t.TempDir()
	cfg := Config{
		RuntimeToken: "kh_live_runtime_token_1234567890", RuntimeControlPlaneURL: controlPlane.URL,
		RuntimeStateDir: stateDir, AuditMaxBytes: defaultAuditMaxBytes,
	}
	provider := auditcrypto.NewProvider(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken)
	provider.Digest(nil) // loads the recipients, as the serve refresh loop does
	local, err := newServeLocalPDP(cfg, serveSeams{auditCrypto: provider})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { local.Close() })
	_, socketHandler := newServeHandlers(cfg, local)
	body, err := json.Marshal(map[string]string{
		"schema": "kei.authorize-request/v1", "tool": "shell", "framework": "pi",
		"shell_command": command, "tool_args_digest": "sha256:" + strings.Repeat("a", 64),
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", strings.NewReader(string(body)))
	req.Header.Set("Authorization", "Bearer "+cfg.RuntimeToken)
	resp := httptest.NewRecorder()
	socketHandler.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK {
		t.Fatalf("authorize status = %d: %s", resp.Code, resp.Body.String())
	}
	auditPath := filepath.Join(stateDir, "audit", "harness-tool.jsonl")
	raw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := keiruntime.NewCollector(auditPath, keiruntime.NewABACFlushClientFromConfig(cfg, time.Second), 100).Run(context.Background()); err != nil {
		t.Fatalf("ship: %v", err)
	}
	return string(raw), shipped, resp.Body.String()
}

// The denied command reaches the control plane only as ciphertext that the
// customer's identity opens. The spool, the flush body, and the response never
// hold its text.
func TestServeShipsShellCommandEncryptedToCustomerKey(t *testing.T) {
	identity, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	const command = `rm -r private-marker && echo "<done>"`
	spool, shipped, response := authorizeShellAndShip(t, []auditcrypto.Recipient{{KeyID: "k1", PublicKey: identity.Recipient().String(), Kind: "customer"}}, command)

	for name, text := range map[string]string{"spool": spool, "flush": shipped, "response": response} {
		if strings.Contains(text, "private-marker") {
			t.Errorf("%s holds the command in plaintext: %s", name, text)
		}
	}
	if strings.Contains(response, "ciphertext") {
		t.Errorf("response carries the ciphertext: %s", response)
	}
	var flush struct {
		Records []struct {
			Decision        string   `json:"decision"`
			ArgsCiphertext  string   `json:"args_ciphertext"`
			RecipientKeyIDs []string `json:"recipient_key_ids"`
		} `json:"records"`
	}
	if err := json.Unmarshal([]byte(shipped), &flush); err != nil || len(flush.Records) != 1 {
		t.Fatalf("flush body %s: %v", shipped, err)
	}
	rec := flush.Records[0]
	if rec.Decision != "deny" || len(rec.RecipientKeyIDs) != 1 || rec.RecipientKeyIDs[0] != "k1" {
		t.Fatalf("decision = %q, recipient_key_ids = %v", rec.Decision, rec.RecipientKeyIDs)
	}
	plain, err := auditcrypto.Decrypt(rec.ArgsCiphertext, identity)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"command":"rm -r private-marker && echo \"<done>\""}`; string(plain) != want {
		t.Fatalf("decrypted %s, want %s", plain, want)
	}
}

// With no usable recipient the record keeps the digest only: there is no
// plaintext fallback.
func TestServeWithoutUsableRecipientShipsDigestOnly(t *testing.T) {
	for name, recipients := range map[string][]auditcrypto.Recipient{
		"no key":      {},
		"invalid key": {{KeyID: "k1", PublicKey: "not-an-age-key", Kind: "customer"}},
		"escrow only": {{KeyID: "e1", PublicKey: "age1unused", Kind: "escrow"}},
	} {
		t.Run(name, func(t *testing.T) {
			spool, shipped, _ := authorizeShellAndShip(t, recipients, "ls private-marker")
			for where, text := range map[string]string{"spool": spool, "flush": shipped} {
				if strings.Contains(text, "private-marker") || strings.Contains(text, "args_ciphertext") || strings.Contains(text, "recipient_key_ids") {
					t.Errorf("%s = %s, want digest only", where, text)
				}
				if !strings.Contains(text, "tool_args_digest") {
					t.Errorf("%s lost the digest: %s", where, text)
				}
			}
		})
	}
}

// The daemon loads the audit recipients itself: authorize never fetches them.
func TestServeLoadsAuditRecipientsAtStartup(t *testing.T) {
	loaded := make(chan struct{}, 16)
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runtime/audit-encryption-recipients":
			select {
			case loaded <- struct{}{}:
			default:
			}
		case "/api/v1/runtime:heartbeat":
			// A rejected heartbeat stops serve, which could then exit
			// before its first recipient fetch.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(controlPlane.Close)
	startServe(t, supervisedServeConfig(controlPlane.URL, t.TempDir()))
	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon never fetched the audit encryption recipients")
	}
}
