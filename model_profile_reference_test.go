package connectorruntime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// ADR-051: `kei-proxy model profile` prints the profile's secret_ref and
// credential_source. During the compatibility window it still prints api_key,
// marked deprecated, with a warning on stderr and a decision audit record in
// the runtime's audit spool; KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false and
// --metadata-only print no key and read no secret store.

func referenceProfileServer(t *testing.T, authType string) *httptest.Server {
	t.Helper()
	body := map[string]any{
		"profile_id": "00000000-0000-4000-8000-0000000d0001", "org_id": "00000000-0000-4000-8000-0000000d0002",
		"agent_id": "00000000-0000-4000-8000-0000000d0003", "display_name": "Discord", "endpoint": "https://api.openai.com/v1",
		"default_model": "gpt-4.1", "auth_type": authType, "status": "active", "is_default": true,
		"credential_store_installation_id": "00000000-0000-4000-8000-0000000d0004",
	}
	if authType == "api_key" {
		body["credential_source"] = "delivered"
		body["secret_backend"] = "aws-secrets-manager"
		body["secret_ref"] = "aws-secrets-manager://us-east-1/kei/model-profiles/00000000-0000-4000-8000-0000000d0001"
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(server.Close)
	return server
}

func stubModelProfileSecretGet(t *testing.T) *int {
	t.Helper()
	calls := 0
	original := modelProfileSecretGet
	modelProfileSecretGet = func(_ context.Context, backend, ref string) (*string, error) {
		calls++
		value := modelKeySentinel
		return &value, nil
	}
	t.Cleanup(func() { modelProfileSecretGet = original })
	return &calls
}

func runModelProfileCaptured(t *testing.T, args ...string) (int, map[string]any, string) {
	t.Helper()
	var code int
	stdout, stderr := captureFDs(t, func() { code = runModelProfile(args) })
	var out map[string]any
	if code == 0 {
		if err := json.Unmarshal([]byte(stdout), &out); err != nil {
			t.Fatalf("stdout is not JSON: %v\n%s", err, stdout)
		}
	}
	return code, out, stderr
}

func readAuditLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func TestRunModelProfileWindowPrintsSecretRefAndDeprecatedKey(t *testing.T) {
	setModelProfileRuntimeEnv(t, referenceProfileServer(t, "api_key").URL)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("KEI_PROXY_AUDIT", auditPath)
	t.Setenv("KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS", "")
	stubModelProfileSecretGet(t)

	code, out, stderr := runModelProfileCaptured(t)
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if out["secret_ref"] != "aws-secrets-manager://us-east-1/kei/model-profiles/00000000-0000-4000-8000-0000000d0001" ||
		out["credential_source"] != "delivered" || out["api_key"] != modelKeySentinel {
		t.Fatalf("output = %v, want secret_ref, credential_source and the deprecated api_key", out)
	}
	if d, _ := out["deprecations"].([]any); len(d) != 1 || d[0] != "model_credential_in_listing" {
		t.Fatalf("deprecations = %v", out["deprecations"])
	}
	if !strings.Contains(stderr, "KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS") || strings.Contains(stderr, modelKeySentinel) {
		t.Fatalf("stderr must warn about the deprecation without the key:\n%s", stderr)
	}
	lines := readAuditLines(t, auditPath)
	if len(lines) != 1 {
		t.Fatalf("audit lines = %d, want 1: %v", len(lines), lines)
	}
	if strings.Contains(lines[0], modelKeySentinel) || strings.Contains(lines[0], "kei/model-profiles") {
		t.Fatalf("audit record leaked the key or its reference: %s", lines[0])
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil {
		t.Fatal(err)
	}
	if rec["tool_name"] != "model-profile:00000000-0000-4000-8000-0000000d0001" || rec["decision"] != "allow" ||
		rec["reason_code"] != keiruntime.ReasonModelCredentialInListing || rec["agent_id"] != "00000000-0000-4000-8000-0000000d0003" {
		t.Fatalf("audit record = %v", rec)
	}
}

func TestRunModelProfileOptOutPrintsNoKey(t *testing.T) {
	setModelProfileRuntimeEnv(t, referenceProfileServer(t, "api_key").URL)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("KEI_PROXY_AUDIT", auditPath)
	t.Setenv("KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS", "false")
	calls := stubModelProfileSecretGet(t)

	code, out, stderr := runModelProfileCaptured(t)
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if _, ok := out["api_key"]; ok || out["secret_ref"] == nil || *calls != 0 {
		t.Fatalf("opt-out output = %v (store reads %d), want secret_ref and no key", out, *calls)
	}
	if _, ok := out["deprecations"]; ok {
		t.Fatalf("opt-out output carries deprecations: %v", out)
	}
	if lines := readAuditLines(t, auditPath); len(lines) != 0 {
		t.Fatalf("opt-out wrote audit records: %v", lines)
	}
}

func TestRunModelProfileMetadataOnlyIncludesSecretRefWithoutKey(t *testing.T) {
	setModelProfileRuntimeEnv(t, referenceProfileServer(t, "api_key").URL)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("KEI_PROXY_AUDIT", auditPath)
	calls := stubModelProfileSecretGet(t)

	code, out, stderr := runModelProfileCaptured(t, "--metadata-only")
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if out["secret_ref"] == nil || out["credential_source"] != "delivered" || *calls != 0 {
		t.Fatalf("metadata-only = %v (store reads %d), want the reference and no store read", out, *calls)
	}
	for _, field := range []string{"api_key", "deprecations", "credential_store_installation_id"} {
		if _, ok := out[field]; ok {
			t.Fatalf("metadata-only printed %s: %v", field, out)
		}
	}
	if lines := readAuditLines(t, auditPath); len(lines) != 0 {
		t.Fatalf("metadata-only wrote audit records: %v", lines)
	}
}

func TestRunModelProfileAuthNoneUnchanged(t *testing.T) {
	setModelProfileRuntimeEnv(t, referenceProfileServer(t, "none").URL)
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("KEI_PROXY_AUDIT", auditPath)
	calls := stubModelProfileSecretGet(t)

	code, out, stderr := runModelProfileCaptured(t)
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, field := range []string{"api_key", "secret_ref", "credential_source", "deprecations"} {
		if _, ok := out[field]; ok {
			t.Fatalf("auth_type none printed %s: %v", field, out)
		}
	}
	if *calls != 0 || len(readAuditLines(t, auditPath)) != 0 {
		t.Fatalf("auth_type none read the store %d times or wrote audit records", *calls)
	}
}
