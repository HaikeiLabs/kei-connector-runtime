package runtime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

func TestPurgeIdleCredentialCacheFlushesUnreferencedStore(t *testing.T) {
	const credential = "idle-cache-credential"
	i11 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"credentials": []map[string]string{{"provider": "github", "access_token": credential, "token_type": "Bearer"}},
		})
	}))
	defer i11.Close()
	store := credrelease.NewStore(credrelease.NewClient(i11.URL, "runtime-token", time.Second))
	if err := store.Load(context.Background(), "u-idle", "subject-token"); err != nil {
		t.Fatal(err)
	}
	entry := &credentialCacheEntry{
		store: store, shared: true, status: credentialStatusReady,
		lastUsed: time.Now().Add(-credentialCacheIdleTTL - time.Second),
	}
	local := &LocalPDP{credentialCache: map[credentialCacheKey]*credentialCacheEntry{
		{installationID: "install", userID: "u-idle"}: entry,
	}}
	if purged := local.purgeIdleCredentialCache(time.Now()); purged != 1 {
		t.Fatalf("purged entries = %d, want 1", purged)
	}
	if err := store.Use(context.Background(), "u-idle", "github", func(string) error {
		t.Fatal("expired cache entry still released a credential")
		return nil
	}); err == nil {
		t.Fatal("expired cache entry did not deny credential use")
	}
}

func TestSessionEndFlushesUnsharedCredentialStore(t *testing.T) {
	const credential = "isolated-session-credential"
	i11 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"credentials": []map[string]string{{"provider": "github", "access_token": credential, "token_type": "Bearer"}},
		})
	}))
	defer i11.Close()

	local := NewLocalPDP(nil, nil)
	defer local.Close()
	local.SetCredentialStore(credrelease.NewStore(credrelease.NewClient(i11.URL, "runtime-token", time.Second)))
	subject := pdp.Subject{UserID: "u-isolated", Status: pdp.StatusLinked, Token: "subject-token"}
	id, err := local.Sessions.Create(subject)
	if err != nil {
		t.Fatal(err)
	}
	local.attachCredentialStore(id, subject)
	if status := local.loadCredentials(context.Background(), id, subject); status != credentialStatusReady {
		t.Fatalf("credential status = %q, want ready", status)
	}
	store := local.credentialStore(id)
	if store == nil {
		t.Fatal("session has no credential store")
	}
	if err := store.Use(context.Background(), subject.UserID, "github", func(token string) error {
		if token != credential {
			t.Fatalf("token = %q, want held credential", token)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if !local.Sessions.EndID(id) {
		t.Fatal("session did not end")
	}
	if err := store.Use(context.Background(), subject.UserID, "github", func(string) error {
		t.Fatal("ended session store still held a credential")
		return nil
	}); err == nil {
		t.Fatal("ended session store did not deny credential use")
	}
}
