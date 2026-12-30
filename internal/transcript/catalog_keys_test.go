package transcript

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

func TestFetchTranscriptKeyMaterialUsesTranscriptPurposeAndRequiresKeyedDigest(t *testing.T) {
	public, _, err := seal.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := seal.EncodeRecipientPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	digest := make([]byte, 32)
	for i := range digest {
		digest[i] = byte(i + 1)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/runtime/audit-encryption-recipients" || r.URL.Query().Get("purpose") != "transcript" {
			t.Errorf("request = %s %s?%s", r.Method, r.URL.Path, r.URL.RawQuery)
		}
		if r.Header.Get("Authorization") != "Bearer runtime-test" {
			t.Errorf("authorization header missing")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"recipients":    []map[string]string{{"key_id": "recipient_1", "public_key": encoded, "kind": "customer"}},
			"digest_key_id": "digest_1", "digest_key": base64.StdEncoding.EncodeToString(digest),
			"expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339),
		})
	}))
	defer server.Close()
	material, err := FetchTranscriptKeyMaterial(context.Background(), server.URL, "runtime-test", server.Client())
	if err != nil {
		t.Fatal(err)
	}
	if len(material.Recipients) != 1 || material.Recipients[0].KeyID != "recipient_1" || material.DigestKeyID != "digest_1" || string(material.DigestKey) != string(digest) {
		t.Fatalf("key material = %+v", material)
	}
}

func TestFetchTranscriptKeyMaterialRejectsEmptyRecipientOrDigest(t *testing.T) {
	for name, body := range map[string]any{
		"empty recipients": map[string]any{"recipients": []any{}, "digest_key_id": "dk", "digest_key": base64.StdEncoding.EncodeToString(make([]byte, 32)), "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)},
		"missing digest":   map[string]any{"recipients": []map[string]string{{"key_id": "key_1", "public_key": "bad", "kind": "customer"}}, "expires_at": time.Now().Add(time.Minute).UTC().Format(time.RFC3339)},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(body) }))
			defer server.Close()
			if _, err := FetchTranscriptKeyMaterial(context.Background(), server.URL, "runtime-test", server.Client()); err == nil {
				t.Fatal("invalid key material accepted")
			}
		})
	}
}
