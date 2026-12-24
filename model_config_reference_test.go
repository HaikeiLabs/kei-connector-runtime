package connectorruntime

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// Model credentials by reference: the runtime names a model profile's secret
// (secret_ref) and the harness reads the key itself. During the one-minor
// compatibility window the listings still return the key, marked deprecated,
// logged and audited, unless KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false.

const modelKeySentinel = "sk-sentinel"

func referenceAPIKeyProfile() *ModelProfile {
	return &ModelProfile{
		ProfileID: "00000000-0000-4000-8000-0000000c0001", OrgID: "00000000-0000-4000-8000-0000000c0003", AgentID: "00000000-0000-4000-8000-0000000c0002",
		DefaultModel: "gpt-4.1", Endpoint: "https://api.openai.com/v1", Status: "active", IsDefault: true,
		AuthType: "api_key", CredentialSource: "reference",
		SecretBackend: "aws-secrets-manager", SecretRef: "aws-secrets-manager://us-east-1/prod/discord/openai",
	}
}

// stubModelProfileAPIKey replaces the secret-store read for the test.
func stubModelProfileAPIKey(t *testing.T, fn func(*ModelProfile) (string, error)) *int {
	t.Helper()
	calls := 0
	original := modelProfileAPIKey
	modelProfileAPIKey = func(p *ModelProfile) (string, error) {
		calls++
		return fn(p)
	}
	t.Cleanup(func() { modelProfileAPIKey = original })
	return &calls
}

func captureSlog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	original := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(original) })
	return &buf
}

func assertMatchesFixture(t *testing.T, body []byte, fixture string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "model-config", fixture))
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatalf("fixture %s: %v", fixture, err)
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("response is not JSON: %v\n%s", err, body)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("response does not match %s\n got: %s\nwant: %s", fixture, body, raw)
	}
}

func serveModelConfig(t *testing.T, cfg Config, profile *ModelProfile, audited *[]string) *httptest.ResponseRecorder {
	t.Helper()
	cfg.RuntimeToken, cfg.RuntimeControlPlaneURL = "kh_live_12345678901234567890", "http://127.0.0.1:1"
	h := &runtimeHTTPHandler{
		cfg: cfg, profiles: fakeRuntimeProfiles{assigned: profile}, client: &http.Client{Timeout: time.Second},
		auditModelCredentialListing: func(_ *http.Request, p *ModelProfile) { *audited = append(*audited, p.ProfileID) },
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/model-config", nil)
	req.Header.Set("Authorization", "Bearer kh_live_12345678901234567890")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	return rec
}

func TestModelConfigWindowReturnsSecretRefAndDeprecatedCredential(t *testing.T) {
	logs := captureSlog(t)
	stubModelProfileAPIKey(t, func(*ModelProfile) (string, error) { return modelKeySentinel, nil })
	var audited []string
	rec := serveModelConfig(t, Config{}, referenceAPIKeyProfile(), &audited)
	assertMatchesFixture(t, rec.Body.Bytes(), "api-key-window.json")
	if len(audited) != 1 || audited[0] != "00000000-0000-4000-8000-0000000c0001" {
		t.Fatalf("audited = %v, want one record for the profile", audited)
	}
	if !strings.Contains(logs.String(), "model_credential_listing_deprecated") {
		t.Fatalf("no deprecation warning logged:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), modelKeySentinel) || strings.Contains(logs.String(), "prod/discord/openai") {
		t.Fatalf("log leaked the key or its reference:\n%s", logs.String())
	}
}

func TestModelConfigOptOutReturnsSecretRefWithoutReadingTheKey(t *testing.T) {
	calls := stubModelProfileAPIKey(t, func(*ModelProfile) (string, error) { return modelKeySentinel, nil })
	var audited []string
	rec := serveModelConfig(t, Config{OmitModelCredentialInListings: true}, referenceAPIKeyProfile(), &audited)
	assertMatchesFixture(t, rec.Body.Bytes(), "api-key-opt-out.json")
	if *calls != 0 || len(audited) != 0 {
		t.Fatalf("opt-out read the key %d times and audited %v; want neither", *calls, audited)
	}
}

func TestModelConfigCredentialUnavailableStillReturnsSecretRef(t *testing.T) {
	stubModelProfileAPIKey(t, func(*ModelProfile) (string, error) { return "", errors.New("AccessDenied") })
	var audited []string
	rec := serveModelConfig(t, Config{}, referenceAPIKeyProfile(), &audited)
	assertMatchesFixture(t, rec.Body.Bytes(), "api-key-credential-unavailable.json")
	if len(audited) != 0 {
		t.Fatalf("audited %v, want none: no key was returned", audited)
	}
}

func TestModelConfigAuthNoneIsUnchanged(t *testing.T) {
	calls := stubModelProfileAPIKey(t, func(*ModelProfile) (string, error) { return modelKeySentinel, nil })
	var audited []string
	profile := &ModelProfile{ProfileID: "p-none", DefaultModel: "llama-3.3-70b", Endpoint: "http://llama.local:8000/v1", Status: "active", AuthType: "none"}
	for _, cfg := range []Config{{}, {OmitModelCredentialInListings: true}} {
		rec := serveModelConfig(t, cfg, profile, &audited)
		assertMatchesFixture(t, rec.Body.Bytes(), "auth-none.json")
	}
	if *calls != 0 || len(audited) != 0 {
		t.Fatalf("auth_type none read a key %d times and audited %v", *calls, audited)
	}
}

func TestModelCredentialInListingsEnv(t *testing.T) {
	for value, omit := range map[string]bool{"": false, "true": false, "1": false, "false": true, "0": true, "off": true, "no": true, "FALSE": true} {
		t.Setenv("KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS", value)
		if got := configFromEnv().OmitModelCredentialInListings; got != omit {
			t.Errorf("KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=%q: omit = %v, want %v", value, got, omit)
		}
	}
}

// Over the real socket, a deprecated key read lands in the decision audit
// spool, and the record never carries the key or its reference.
func TestModelConfigSocketAuditsDeprecatedCredentialRead(t *testing.T) {
	profile := referenceAPIKeyProfile()
	cp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/v1/runtime/model-profiles/") {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(profile)
	}))
	defer cp.Close()
	stubModelProfileAPIKey(t, func(*ModelProfile) (string, error) { return modelKeySentinel, nil })
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	cfg := Config{
		RuntimeToken: credTestToken, RuntimeControlPlaneURL: cp.URL,
		RuntimeStateDir: t.TempDir(), AuditPath: auditPath,
	}
	local, err := newServeLocalPDP(cfg, serveSeams{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(local.Close)
	_, h := newServeHandlers(cfg, local)
	c, _ := serveSocketForTest(t, h)
	r := socketDo(t, c, http.MethodGet, "/v1/model-config", "")
	if r.code != http.StatusOK || !strings.Contains(r.dump, `"secret_ref"`) {
		t.Fatalf("GET /v1/model-config = %d:\n%s", r.code, r.dump)
	}
	f, err := os.Open(auditPath)
	if err != nil {
		t.Fatalf("no audit spool: %v", err)
	}
	defer f.Close()
	var records []map[string]any
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, modelKeySentinel) || strings.Contains(line, "prod/discord/openai") {
			t.Fatalf("audit record leaked the key or its reference: %s", line)
		}
		var rec map[string]any
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatal(err)
		}
		records = append(records, rec)
	}
	if len(records) != 1 {
		t.Fatalf("audit records = %d, want 1: %v", len(records), records)
	}
	rec := records[0]
	if rec["tool_name"] != "model-config:"+profile.ProfileID || rec["decision"] != "allow" ||
		rec["reason_code"] != keiruntime.ReasonModelCredentialInListing {
		t.Fatalf("audit record = %v", rec)
	}
	if _, ok := rec["credential_kind"]; ok {
		t.Fatalf("audit record carries credential_kind, which audit:flush accepts only for connectors: %v", rec)
	}
}
