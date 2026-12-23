package connectorruntime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type signingKeyTestClient struct {
	keyIDs     []string
	publicKeys []string
	err        error
}

func (c *signingKeyTestClient) RegisterTranscriptSigningKey(_ context.Context, token, publicKey string) (string, error) {
	if strings.Contains(publicKey, token) {
		return "", errorsForTest("credential leaked in public key")
	}
	c.publicKeys = append(c.publicKeys, publicKey)
	if c.err != nil {
		return "", c.err
	}
	id := "signing-key-" + string(rune('0'+len(c.keyIDs)+1))
	c.keyIDs = append(c.keyIDs, id)
	return id, nil
}

func errorsForTest(message string) error { return fmt.Errorf("%s", message) }

func TestTranscriptSigningKeyLifecyclePersistsPrivateKeySecurelyAndReuses(t *testing.T) {
	dir := t.TempDir()
	client := &signingKeyTestClient{}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	status := reconcileTranscriptSigningKey(context.Background(), dir, "credential-one", client, now, io.Discard)
	if !status.CaptureAvailable || status.KeyID != "signing-key-1" || len(client.publicKeys) != 1 {
		t.Fatalf("first reconcile status=%+v keys=%v", status, client.keyIDs)
	}
	path := transcriptSigningKeyFile(dir)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("private state mode=%v err=%v", info, err)
	}
	if info, err := os.Stat(filepath.Dir(path)); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("state directory mode=%v err=%v", info, err)
	}
	state, err := loadTranscriptSigningKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if state.Status != "ACTIVE" || state.KeyID != status.KeyID {
		t.Fatalf("persisted status = %q key id=%q, want active/%q", state.Status, state.KeyID, status.KeyID)
	}
	private, err := base64.StdEncoding.DecodeString(state.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(client.publicKeys[0]), string(private)) {
		t.Fatal("private key appeared in registration")
	}
	status = reconcileTranscriptSigningKey(context.Background(), dir, "credential-one", client, now.Add(24*time.Hour), io.Discard)
	if !status.CaptureAvailable || len(client.publicKeys) != 1 {
		t.Fatalf("same credential should reuse registration: status=%+v registrations=%d", status, len(client.publicKeys))
	}
	if !TranscriptSigningKeyStatus(dir).CaptureAvailable {
		t.Fatal("registered key status should be available")
	}
	if _, keyID, err := loadSigningPrivateKey(dir); err != nil || keyID != "signing-key-1" {
		t.Fatalf("load signer keyID=%q err=%v", keyID, err)
	}
	sealer, err := NewTranscriptSealer(dir, "digest-key-1", []byte("workspace digest secret"))
	if err != nil || sealer.SignerKeyID != "signing-key-1" || sealer.PipelineVersion == "" {
		t.Fatalf("registered transcript sealer = %+v, err=%v", sealer, err)
	}
}

func TestTranscriptSigningKeyRotatesOnCredentialChangeAndAge(t *testing.T) {
	dir := t.TempDir()
	client := &signingKeyTestClient{}
	now := time.Now().UTC()
	first := reconcileTranscriptSigningKey(context.Background(), dir, "credential-one", client, now, io.Discard)
	second := reconcileTranscriptSigningKey(context.Background(), dir, "credential-two", client, now.Add(time.Minute), io.Discard)
	third := reconcileTranscriptSigningKey(context.Background(), dir, "credential-two", client, now.Add(366*24*time.Hour), io.Discard)
	if first.KeyID == second.KeyID || second.KeyID == third.KeyID || len(client.publicKeys) != 3 {
		t.Fatalf("rotation statuses: first=%+v second=%+v third=%+v", first, second, third)
	}
	state, err := loadTranscriptSigningKey(dir)
	if err != nil || state.CredentialHash != signingCredentialHash("credential-two") {
		t.Fatalf("latest credential hash not retained: state=%+v err=%v", state, err)
	}
}

func TestTranscriptSigningKeyRegistrationFailureIsCountedAndUnavailable(t *testing.T) {
	dir := t.TempDir()
	client := &signingKeyTestClient{err: errorsForTest("offline")}
	var warning strings.Builder
	status := reconcileTranscriptSigningKey(context.Background(), dir, "credential", client, time.Now(), &warning)
	if status.CaptureAvailable || status.State != "registration_failed" || status.RegistrationFailures != 1 {
		t.Fatalf("status=%+v", status)
	}
	if TranscriptSigningKeyStatus(dir).CaptureAvailable {
		t.Fatal("failed registration must not enable capture")
	}
	if _, _, err := loadSigningPrivateKey(dir); err == nil {
		t.Fatal("failed registration must not expose signer")
	}
	if !strings.Contains(warning.String(), "capture unavailable") {
		t.Fatalf("warning=%q", warning.String())
	}
	failedPublicKey := client.publicKeys[0]
	client.err = nil
	status = reconcileTranscriptSigningKey(context.Background(), dir, "credential", client, time.Now(), io.Discard)
	if !status.CaptureAvailable || status.RegistrationFailures != 1 || client.publicKeys[1] == failedPublicKey {
		t.Fatalf("retry status=%+v", status)
	}
}

func TestTranscriptSigningKeyRejectsInsecureOrCorruptState(t *testing.T) {
	dir := t.TempDir()
	path := transcriptSigningKeyFile(dir)
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"algorithm":"ML-DSA-65","private_key":"bad"}`), 0644); err != nil {
		t.Fatal(err)
	}
	if TranscriptSigningKeyStatus(dir).CaptureAvailable {
		t.Fatal("insecure state must fail closed")
	}
	if _, err := loadTranscriptSigningKey(dir); err == nil {
		t.Fatal("insecure mode accepted")
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadTranscriptSigningKey(dir); err == nil {
		t.Fatal("malformed state accepted")
	}
}

func TestRegisterTranscriptSigningKeyHTTPContractDoesNotSendPrivateMaterial(t *testing.T) {
	var received bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/v1/runtime/signing-keys" || r.Header.Get("Authorization") != "Bearer runtime-secret" {
			t.Errorf("request = %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["alg"] != "ML-DSA-65" || body["public_key"] == "" || len(body) != 2 {
			t.Errorf("body=%v", body)
		}
		if strings.Contains(r.URL.String(), "private") {
			t.Error("private material in URL")
		}
		received = true
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"key_id":"7d21ea4e-b9b4-4fb8-b19b-197474d9f7cc","state":"ACTIVE"}`)
	}))
	defer server.Close()
	keyID, err := NewRuntimeClient(server.URL, time.Second).RegisterTranscriptSigningKey(context.Background(), "runtime-secret", "BASE64-PUBLIC")
	if err != nil || keyID != "7d21ea4e-b9b4-4fb8-b19b-197474d9f7cc" || !received {
		t.Fatalf("keyID=%q received=%v err=%v", keyID, received, err)
	}
}

func TestRegisterTranscriptSigningKeyRejectsInvalidCatalogResponse(t *testing.T) {
	for name, response := range map[string]string{
		"invalid ID":    `{"key_id":"not-a-uuid","state":"ACTIVE"}`,
		"inactive":      `{"key_id":"7d21ea4e-b9b4-4fb8-b19b-197474d9f7cc","state":"RETIRED"}`,
		"missing state": `{"key_id":"7d21ea4e-b9b4-4fb8-b19b-197474d9f7cc"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, response)
			}))
			defer server.Close()
			if _, err := NewRuntimeClient(server.URL, time.Second).RegisterTranscriptSigningKey(context.Background(), "runtime-secret", "BASE64-PUBLIC"); err == nil {
				t.Fatal("invalid registration response unexpectedly accepted")
			}
		})
	}
}
