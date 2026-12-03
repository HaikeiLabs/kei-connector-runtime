package runtime_test

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credentials"
	cryptobox "github.com/HaikeiLabs/kei-connector-runtime/internal/crypto"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

func TestTwoDaemonsResolveAfterOneCredentialSync(t *testing.T) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().NewPrivateKey(keyBytes)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := cryptobox.Seal(pgDSN, key.PublicKey(), "runtime-1", "key-1")
	if err != nil {
		t.Fatal(err)
	}
	active := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer installation-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/v1/runtime/credential-delivery:claim":
			json.NewEncoder(w).Encode(map[string]any{"delivery": map[string]any{"operation_id": "op-1", "recipient_id": "rec-1", "generation_id": "gen-1", "generation": 1, "secret_backend": pgBackend, "secret_ref": pgDeliveredRef, "sealed_payload": sealed, "recipient_key_id": "key-1", "idempotency_key": "gen-1", "operation_kind": "connector_secret", "connector_id": pgConnectorID, "field": pgField}})
		case "/api/v1/runtime/credential-delivery:ack":
			active = true
			json.NewEncoder(w).Encode(map[string]string{"status": "acknowledged"})
		case "/api/v1/runtime/connector-credential-locations":
			rows := []invoke.CredentialLocation{}
			if active {
				rows = append(rows, invoke.CredentialLocation{ConnectorID: pgConnectorID, Field: pgField, CredentialSource: "delivered", SecretBackend: pgBackend, SecretRef: pgDeliveredRef, Generation: 1})
			}
			w.Header().Set("ETag", `"1"`)
			json.NewEncoder(w).Encode(map[string]any{"connector_credential_locations": rows, "next_page_token": ""})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	store := &pgSecretStore{values: map[string]string{}}
	dirA, dirB := t.TempDir(), t.TempDir()
	out, err := credentials.Sync(context.Background(), credentials.Config{ControlPlaneURL: server.URL, RuntimeToken: "installation-token", KeyID: "key-1", PrivateKey: base64.RawStdEncoding.EncodeToString(keyBytes), Timeout: time.Second, ConnectorIndexPath: filepath.Join(dirA, "connector-credentials.json")}, store, func(context.Context) (string, error) { return "runtime-1", nil })
	if err != nil || !out.Success {
		t.Fatalf("credential sync failed: %v", err)
	}
	if _, err := credentials.ReadConnectorReference(filepath.Join(dirB, "connector-credentials.json"), pgConnectorID, pgField); err == nil {
		t.Fatal("second daemon unexpectedly has a local index")
	}
	for _, dir := range []string{dirA, dirB} {
		rig := newPGRig(t, pgRigOptions{stateDir: dir, sharedStore: store, locations: keiruntime.NewConnectorCredentialLocationsClient(server.URL, "installation-token", time.Second)})
		createSession(t, rig.h, "ext-alice")
		descriptor := policybundle.Connector{ID: pgConnectorID, CredentialSource: "opaque_ref", AccountModel: "shared", CredentialRef: "kei://connectors/" + pgConnectorID + "/" + pgField, CredentialBackend: pgBackend}
		value, err := rig.pdp.ConnectorSecrets().Resolve(context.Background(), descriptor)
		if err != nil || value != pgDSN {
			t.Fatalf("daemon failed to resolve synced connector: %v", err)
		}
	}
}

func (s *pgSecretStore) Put(_ context.Context, backend, ref, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[backend+"|"+ref] = value
	return nil
}
func (s *pgSecretStore) Delete(_ context.Context, backend, ref string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.values, backend+"|"+ref)
	return nil
}
func (s *pgSecretStore) Validate(ctx context.Context, backend, ref string) error {
	_, err := s.Get(ctx, backend, ref)
	return err
}
