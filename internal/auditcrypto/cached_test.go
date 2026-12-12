package auditcrypto

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// EncryptCached is called while a caller waits for an authorization decision,
// so it must never reach the control plane, with a cold cache included.
func TestEncryptCachedNeverFetches(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if ciphertext, keyIDs := NewProvider(srv.URL, "test-token").EncryptCached([]byte(`{"command":"ls"}`)); ciphertext != "" || keyIDs != nil {
		t.Fatalf("cold cache encrypted to %v: %q", keyIDs, ciphertext)
	}
	if hits.Load() != 0 {
		t.Fatalf("EncryptCached made %d requests, want 0", hits.Load())
	}
}

func TestKeepFreshLoadsRecipientsForEncryptCached(t *testing.T) {
	identity := newTestIdentity(t)
	srv := newTestServer(t, make([]byte, 32), "dk", []Recipient{{KeyID: "k1", PublicKey: identity.Recipient().String(), Kind: "customer"}})
	defer srv.Close()
	p := NewProvider(srv.URL, "test-token")
	stop := p.KeepFresh(context.Background())

	const args = `{"command":"git status"}`
	var ciphertext string
	var keyIDs []string
	for deadline := time.Now().Add(5 * time.Second); ciphertext == "" && time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		ciphertext, keyIDs = p.EncryptCached([]byte(args))
	}
	if len(keyIDs) != 1 || keyIDs[0] != "k1" {
		t.Fatalf("recipient key ids = %v, want [k1]", keyIDs)
	}
	plain, err := Decrypt(ciphertext, identity)
	if err != nil || string(plain) != args {
		t.Fatalf("decrypted %q, err %v", plain, err)
	}

	stopped := make(chan struct{})
	go func() { stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return")
	}
}
