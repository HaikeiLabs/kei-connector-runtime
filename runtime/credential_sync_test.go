package runtime

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/crypto"
)

// HAI-1000: `kei-proxy credential sync` resolves the catalog's external
// credential refs after the delivery sync, and reports connectors only.

const (
	syncTestToken        = "runtime-token-sync-test"
	syncTestConnector    = "00000000-0000-4000-8000-00000000c003"
	syncTestRef          = "crm-api-key"
	syncTestInstallation = "00000000-0000-4000-8000-0000000000aa"
	syncTestPlaintext    = "never-plaintext-sync-exit-code"
	syncTestDeliveryRef  = "aws-secrets-manager:///sync-exit-code-profile"
)

const defaultRefsBody = `{"connector_credential_locations":[{"connector_id":"` + syncTestConnector + `","field":"api_key","credential_source":"reference","credential_ref":"` + syncTestRef + `","status":"pending"}],"next_page_token":""}`

type fakeCredentialConfig struct {
	url string
	// priv is the base64 X25519 private key for tests with a pending
	// delivery; empty keeps the no-delivery default.
	priv string
}

func (fakeCredentialConfig) IsRuntime() bool            { return true }
func (c fakeCredentialConfig) ControlPlaneURL() string  { return c.url }
func (fakeCredentialConfig) Token() string              { return syncTestToken }
func (fakeCredentialConfig) SyncKeyID() string          { return "sync-key-1" }
func (fakeCredentialConfig) SyncPrivateKeyFile() string { return "" }

func (c fakeCredentialConfig) SyncPrivateKey() string {
	if c.priv != "" {
		return c.priv
	}
	return "unused-no-delivery-pending"
}

type syncCatalog struct {
	mu        sync.Mutex
	refsCalls int
	refsAuth  string
	refsCode  int
	// refsBody overrides the default one-ref listing when set.
	refsBody string
	// delivery, when set, is served as the claim response's delivery.
	delivery map[string]any
	// acks records the bodies of acknowledged delivery results.
	acks [][]byte
}

func (c *syncCatalog) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/runtime/whoami":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "00000000-0000-4000-8000-0000000000aa", "org_id": "00000000-0000-4000-8000-0000000000bb", "platform": "cli"})
		case "/api/v1/runtime/credential-delivery:claim":
			c.mu.Lock()
			delivery := c.delivery
			c.mu.Unlock()
			if delivery == nil {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"delivery": delivery})
		case "/api/v1/runtime/credential-delivery:ack":
			b, _ := io.ReadAll(r.Body)
			c.mu.Lock()
			c.acks = append(c.acks, b)
			c.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "acknowledged"})
		case "/api/v1/runtime/connector-credential-locations":
			c.mu.Lock()
			c.refsCalls++
			c.refsAuth = r.Header.Get("Authorization")
			code := c.refsCode
			c.mu.Unlock()
			if code != 0 {
				w.WriteHeader(code)
				return
			}
			body := c.refsBody
			if body == "" {
				body = defaultRefsBody
			}
			_, _ = io.WriteString(w, body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runSyncForTest(t *testing.T, catalog *syncCatalog) (int, string, string) {
	return runSyncWithPrivateKey(t, catalog, "")
}

func runSyncWithPrivateKey(t *testing.T, catalog *syncCatalog, priv string) (int, string, string) {
	t.Helper()
	t.Setenv("KEI_RUNTIME_STATE_DIR", t.TempDir())
	var stdout, stderr bytes.Buffer
	code := runCredentialSync(nil, &stdout, &stderr, fakeCredentialConfig{url: catalog.server(t).URL, priv: priv})
	for name, text := range map[string]string{"stdout": stdout.String(), "stderr": stderr.String()} {
		if strings.Contains(text, syncTestToken) || strings.Contains(text, syncTestRef) || strings.Contains(text, syncTestPlaintext) {
			t.Fatalf("%s leaks the token, a ref or plaintext: %q", name, text)
		}
	}
	return code, stdout.String(), stderr.String()
}

// sealTestDelivery seals plaintext to a fresh X25519 key the way the control
// plane does, returning the base64 private key for the fake config.
func sealTestDelivery(t *testing.T) (privB64, sealed string) {
	t.Helper()
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	sealedText, err := crypto.Seal(syncTestPlaintext, key.PublicKey(), syncTestInstallation, "sync-key-1")
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawStdEncoding.EncodeToString(keyBytes), sealedText
}

// unreachableStoreEnv configures a genuinely unreachable AWS Secrets Manager
// store: the documented local-endpoint override pointed at a port nothing
// listens on, with static credentials so the SDK never touches instance
// metadata.
func unreachableStoreEnv(t *testing.T) {
	t.Helper()
	t.Setenv("KEI_SECRETS_BACKEND", "aws-secrets-manager")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "sync-exit-code-test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sync-exit-code-test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("KEI_AWS_SECRETS_MANAGER_ENDPOINT", "http://127.0.0.1:1")
}

// syncOutputJSON mirrors the sync command's JSON output for assertions.
type syncOutputJSON struct {
	Claimed      bool   `json:"claimed"`
	Success      bool   `json:"success"`
	Error        string `json:"error"`
	Backend      string `json:"backend"`
	SecretName   string `json:"secret_name"`
	ExternalRefs *struct {
		Listed     bool     `json:"listed"`
		Unresolved []string `json:"unresolved_connector_ids"`
		Refs       []struct {
			ConnectorID string `json:"connector_id"`
			Reason      string `json:"reason"`
		} `json:"unresolved"`
	} `json:"external_refs"`
}

// TestCredentialSyncFailsWhenSecretStoreIsUnreachable fixes the sync exit
// contract: when the configured secret store cannot be reached, the
// external-ref check reports a backend error for every listed ref. The
// command must exit non-zero — operators and health checks read exit 0 as
// success — and its stderr message must name the backend kind that could not
// be reached, never a reference or a value.
func TestCredentialSyncFailsWhenSecretStoreIsUnreachable(t *testing.T) {
	unreachableStoreEnv(t)
	catalog := &syncCatalog{}
	code, stdout, stderr := runSyncForTest(t, catalog)
	if code != 1 {
		t.Fatalf("exit=%d, want 1 when the secret store is unreachable; stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "credential sync failed") || !strings.Contains(stderr, "aws-secrets-manager") {
		t.Fatalf("stderr must name the backend kind that could not be reached, got %q", stderr)
	}
	var out syncOutputJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout %q: %v", stdout, err)
	}
	if out.ExternalRefs == nil || !out.ExternalRefs.Listed || len(out.ExternalRefs.Unresolved) != 1 || out.ExternalRefs.Refs[0].Reason != "backend_error" {
		t.Fatalf("output = %s", stdout)
	}
}

// TestCredentialSyncFailsWhenDeliveryWriteFails covers the same contract for
// the delivery path: a claimed delivery whose backend write fails is already
// acknowledged to the control plane as a failure, so a zero exit contradicts
// the ack. The command must exit non-zero and name the backend kind.
func TestCredentialSyncFailsWhenDeliveryWriteFails(t *testing.T) {
	unreachableStoreEnv(t)
	priv, sealed := sealTestDelivery(t)
	catalog := &syncCatalog{delivery: map[string]any{
		"operation_id": "op-sync-exit-code", "recipient_id": "rec-sync-exit-code",
		"secret_backend": "aws-secrets-manager", "secret_ref": syncTestDeliveryRef,
		"sealed_payload": sealed, "recipient_key_id": "sync-key-1", "idempotency_key": "idem-sync-exit-code",
	}}
	code, stdout, stderr := runSyncWithPrivateKey(t, catalog, priv)
	if code != 1 {
		t.Fatalf("exit=%d, want 1 when the delivery write fails; stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "credential sync failed") || !strings.Contains(stderr, "aws-secrets-manager") {
		t.Fatalf("stderr must name the backend kind that could not be written, got %q", stderr)
	}
	var out syncOutputJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout %q: %v", stdout, err)
	}
	if !out.Claimed || out.Success || out.Error != "backend_write_error" {
		t.Fatalf("output = %s", stdout)
	}
	catalog.mu.Lock()
	acks := len(catalog.acks)
	catalog.mu.Unlock()
	if acks != 1 {
		t.Fatalf("acks = %d, want 1", acks)
	}
}

// TestCredentialSyncSucceedsWithReachableSecretStore is the complementary
// case: a reachable store validates the listed ref and the command exits 0
// with no failure message.
func TestCredentialSyncSucceedsWithReachableSecretStore(t *testing.T) {
	t.Setenv("KEI_SECRETS_BACKEND", "aws-secrets-manager")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_ACCESS_KEY_ID", "sync-exit-code-test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sync-exit-code-test")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"SecretString": "present"})
	}))
	t.Cleanup(backend.Close)
	t.Setenv("KEI_AWS_SECRETS_MANAGER_ENDPOINT", backend.URL)
	catalog := &syncCatalog{}
	code, stdout, stderr := runSyncForTest(t, catalog)
	if code != 0 {
		t.Fatalf("exit=%d, want 0 with a reachable store; stdout=%s stderr=%s", code, stdout, stderr)
	}
	if strings.Contains(stderr, "credential sync failed") {
		t.Fatalf("stderr = %q", stderr)
	}
	var out syncOutputJSON
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout %q: %v", stdout, err)
	}
	if out.ExternalRefs == nil || !out.ExternalRefs.Listed || len(out.ExternalRefs.Unresolved) != 0 {
		t.Fatalf("output = %s", stdout)
	}
}

func TestCredentialSyncResolvesExternalRefs(t *testing.T) {
	t.Setenv("KEI_SECRETS_BACKEND", "azure-key-vault")
	t.Setenv("KEI_SECRETS_AZURE_VAULT_URL", "")
	catalog := &syncCatalog{}
	code, stdout, stderr := runSyncForTest(t, catalog)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr)
	}
	if catalog.refsCalls != 1 || catalog.refsAuth != "Bearer "+syncTestToken {
		t.Fatalf("refs calls=%d", catalog.refsCalls)
	}
	var out struct {
		Claimed      bool `json:"claimed"`
		ExternalRefs *struct {
			Listed     bool     `json:"listed"`
			Unresolved []string `json:"unresolved_connector_ids"`
		} `json:"external_refs"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("stdout %q: %v", stdout, err)
	}
	if out.Claimed || out.ExternalRefs == nil || !out.ExternalRefs.Listed || len(out.ExternalRefs.Unresolved) != 1 || out.ExternalRefs.Unresolved[0] != syncTestConnector {
		t.Fatalf("output = %s", stdout)
	}
	if strings.Count(stderr, "KEI_SECRETS_AZURE_VAULT_URL") != 1 {
		t.Fatalf("want one warning naming KEI_SECRETS_AZURE_VAULT_URL, got %q", stderr)
	}
}

func TestCredentialSyncSurvivesAnExternalRefsFailure(t *testing.T) {
	t.Setenv("KEI_SECRETS_BACKEND", "")
	catalog := &syncCatalog{refsCode: http.StatusInternalServerError}
	code, stdout, stderr := runSyncForTest(t, catalog)
	if code != 0 || !strings.Contains(stderr, "resolve external credential refs") || strings.Contains(stdout, "external_refs") {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}
