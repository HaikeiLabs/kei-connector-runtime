package runtime_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// sessionI11 is a fake identity service that records the subject token of
// each connectorCredentials:resolve call and returns one github credential.
type sessionI11 struct {
	mu           sync.Mutex
	subjects     []string
	failuresLeft int
}

func (f *sessionI11) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.subjects = append(f.subjects, r.Header.Get("X-Kei-Subject-Token"))
	if f.failuresLeft > 0 {
		f.failuresLeft--
		f.mu.Unlock()
		http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
		return
	}
	f.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"credentials": []map[string]string{{"provider": "github", "access_token": "gh-session-token", "token_type": "Bearer"}},
	})
}

func (f *sessionI11) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.subjects...)
}

func newCredentialPDP(t *testing.T, stateDir string) (*keiruntime.LocalPDP, *sessionI11) {
	t.Helper()
	f := &sessionI11{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	l := keiruntime.NewLocalPDP(connectorruntime.Config{
		RuntimeToken:           policyTestToken,
		RuntimeControlPlaneURL: "https://kei.example",
		RuntimeStateDir:        stateDir,
	}, nil)
	l.SetCredentialStore(credrelease.NewStore(credrelease.NewClient(srv.URL, policyTestToken, 5*time.Second)))
	return l, f
}

// requireHeld asserts the session holds the github credential.
func requireHeld(t *testing.T, l *keiruntime.LocalPDP, sessionID, subject string) {
	t.Helper()
	err := l.UseCredential(context.Background(), sessionID, subject, "github", func(token string) error {
		if token != "gh-session-token" {
			return errors.New("unexpected credential")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("credential not held: %v", err)
	}
}

// requireFlushed asserts the session holds no credential.
func requireFlushed(t *testing.T, l *keiruntime.LocalPDP, sessionID, subject string) {
	t.Helper()
	err := l.UseCredential(context.Background(), sessionID, subject, "github", func(string) error {
		t.Fatal("callback ran with a flushed credential")
		return nil
	})
	var denied *credrelease.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("err = %v, want a denial", err)
	}
}

func TestSessionCredentialsCacheSurvivesIdleSweep(t *testing.T) {
	l, f := newCredentialPDP(t, t.TempDir())
	l.SetIdentity(&keiruntime.Identity{ID: "inst-cache-test", OrgID: "org-cache-test", WorkspaceID: strPtr("ws-cache-test")})
	l.SetKeychain(&fakeKeychain{token: "cli-subject-token", userID: "u-1"})
	l.SetSessionIdleTTL(10 * time.Millisecond)
	h := sessionHandler(t, l)

	firstResponse := sessionRequest(h, http.MethodPut, "/v1/session", "", `{"schema":"kei.session/v2","source":"cli"}`)
	if firstResponse.Code != http.StatusCreated {
		t.Fatalf("first session = %d %s", firstResponse.Code, firstResponse.Body.String())
	}
	var first struct {
		SessionID        string `json:"session_id"`
		CredentialStatus string `json:"credential_status"`
	}
	if err := json.Unmarshal(firstResponse.Body.Bytes(), &first); err != nil {
		t.Fatal(err)
	}
	if first.CredentialStatus != "ready" {
		t.Fatalf("credential_status = %q, want ready", first.CredentialStatus)
	}
	time.Sleep(20 * time.Millisecond)
	if ended := l.Sessions.Sweep(); len(ended) != 1 || ended[0] != first.SessionID {
		t.Fatalf("swept sessions = %v, want %q", ended, first.SessionID)
	}
	requireFlushed(t, l, first.SessionID, "u-1")

	second := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	requireHeld(t, l, second, "u-1")
	if got := f.calls(); len(got) != 1 {
		t.Fatalf("I11 calls after idle sweep = %d, want one shared user load", len(got))
	}
}

func TestSessionCredentialsAreScopedByUser(t *testing.T) {
	l, f := newCredentialPDP(t, t.TempDir())
	l.SetIdentity(&keiruntime.Identity{ID: "inst-cache-test", OrgID: "org-cache-test", WorkspaceID: strPtr("ws-cache-test")})
	keychain := &fakeKeychain{token: "first-subject-token", userID: "u-1"}
	l.SetKeychain(keychain)
	h := sessionHandler(t, l)
	first := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	keychain.token, keychain.userID = "second-subject-token", "u-2"
	second := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	requireHeld(t, l, first, "u-1")
	requireHeld(t, l, second, "u-2")
	if got := f.calls(); len(got) != 2 {
		t.Fatalf("I11 calls for separate users = %d, want 2", len(got))
	}
}

func TestSessionCredentialLoadRetriesTransientFailure(t *testing.T) {
	l, f := newCredentialPDP(t, t.TempDir())
	f.failuresLeft = 2
	l.SetKeychain(&fakeKeychain{token: "cli-subject-token", userID: "u-1"})
	h := sessionHandler(t, l)
	response := sessionRequest(h, http.MethodPut, "/v1/session", "", `{"schema":"kei.session/v2","source":"cli"}`)
	if response.Code != http.StatusCreated {
		t.Fatalf("session = %d %s", response.Code, response.Body.String())
	}
	var out struct {
		CredentialStatus string `json:"credential_status"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.CredentialStatus != "ready" {
		t.Fatalf("credential_status = %q, want ready", out.CredentialStatus)
	}
	if got := len(f.calls()); got != 3 {
		t.Fatalf("I11 attempts = %d, want 3", got)
	}
}

func TestSessionCredentialsFetchedOnceForLinkedCLISession(t *testing.T) {
	l, f := newCredentialPDP(t, t.TempDir())
	l.SetKeychain(&fakeKeychain{token: "cli-subject-token", userID: "u-1"})
	h := sessionHandler(t, l)

	id := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	for range 20 {
		requireHeld(t, l, id, "u-1")
	}
	if got := f.calls(); len(got) != 1 || got[0] != "cli-subject-token" {
		t.Fatalf("I11 calls = %v, want one with the cli token", got)
	}
}

func TestSessionCredentialsCannotUseEmptySessionStore(t *testing.T) {
	f := &sessionI11{}
	srv := httptest.NewServer(f)
	defer srv.Close()
	l := keiruntime.NewLocalPDP(connectorruntime.Config{RuntimeToken: policyTestToken, RuntimeControlPlaneURL: srv.URL}, nil)
	store := credrelease.NewStore(credrelease.NewClient(srv.URL, policyTestToken, 5*time.Second))
	if err := store.Load(context.Background(), "u-1", "subject-token"); err != nil {
		t.Fatal(err)
	}
	l.SetCredentialStore(store)
	err := l.UseCredential(context.Background(), "", "u-1", "github", func(string) error {
		t.Fatal("empty session accessed a credential store")
		return nil
	})
	var denied *credrelease.DeniedError
	if !errors.As(err, &denied) {
		t.Fatalf("empty session error = %v, want credential denial", err)
	}
}

func TestSessionCredentialsFlushOnEveryEndPath(t *testing.T) {
	ends := map[string]func(t *testing.T, l *keiruntime.LocalPDP, h http.Handler, id string){
		"DELETE /v1/session": func(t *testing.T, _ *keiruntime.LocalPDP, h http.Handler, id string) {
			rec := sessionRequest(h, http.MethodDelete, "/v1/session", id, "")
			if rec.Code != http.StatusNoContent {
				t.Fatalf("DELETE = %d", rec.Code)
			}
		},
		"daemon Close": func(_ *testing.T, l *keiruntime.LocalPDP, _ http.Handler, _ string) {
			l.Close()
		},
		"installation revoked": func(_ *testing.T, l *keiruntime.LocalPDP, _ http.Handler, _ string) {
			l.AfterSync(keiruntime.ErrInstallationRevoked)
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			l, f := newCredentialPDP(t, t.TempDir())
			l.SetKeychain(&fakeKeychain{token: "cli-subject-token", userID: "u-1"})
			h := sessionHandler(t, l)
			id := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
			requireHeld(t, l, id, "u-1")
			end(t, l, h, id)
			requireFlushed(t, l, id, "u-1")
			if got := len(f.calls()); got != 1 {
				t.Fatalf("I11 calls = %d, want 1 (no fetch after the session ended)", got)
			}
		})
	}
}

func TestSessionCredentialsNewLinkedPUTReplacesCredentials(t *testing.T) {
	l, f := newCredentialPDP(t, t.TempDir())
	kc := &fakeKeychain{token: "first-token", userID: "u-1"}
	l.SetKeychain(kc)
	h := sessionHandler(t, l)
	first := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	kc.token = "second-token"
	second := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	requireHeld(t, l, first, "u-1")
	requireHeld(t, l, second, "u-1")
	if got := f.calls(); len(got) != 2 || got[0] != "first-token" || got[1] != "second-token" {
		t.Fatalf("I11 subject tokens = %v", got)
	}
}

func TestSessionCredentialsBundleIdentityUsesItsSubjectToken(t *testing.T) {
	dir := t.TempDir()
	activateBundle(t, dir, bundleWithIdentities(t, []policybundle.Identity{
		{Source: "discord", ExternalID: "ext-linked", UserID: "u-alice", Status: "linked", SubjectToken: "es256-subject-alice"},
		{Source: "discord", ExternalID: "ext-pending", UserID: "u-bob", Status: "pending", SubjectToken: "es256-subject-bob"},
	}))
	l, f := newCredentialPDP(t, dir)
	l.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001")})
	h := sessionHandler(t, l)

	pending := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-pending"}`)
	if got := f.calls(); len(got) != 0 {
		t.Fatalf("non-linked subject fetched credentials: %v", got)
	}
	requireFlushed(t, l, pending, "u-bob")

	linked := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-linked"}`)
	requireHeld(t, l, linked, "u-alice")
	if got := f.calls(); len(got) != 1 || got[0] != "es256-subject-alice" {
		t.Fatalf("I11 subject tokens = %v", got)
	}
}

func TestSessionCredentialsReconcileRevocationFlushes(t *testing.T) {
	dir := t.TempDir()
	activateBundle(t, dir, bundleWithIdentities(t, []policybundle.Identity{
		{Source: "discord", ExternalID: "ext-linked", UserID: "u-alice", Status: "linked", SubjectToken: "es256-subject-alice"},
	}))
	l, f := newCredentialPDP(t, dir)
	l.SetIdentity(&keiruntime.Identity{ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001")})
	h := sessionHandler(t, l)
	id := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-linked"}`)
	requireHeld(t, l, id, "u-alice")

	// The next bundle no longer grants the subject.
	next := bundleWithIdentities(t, []policybundle.Identity{
		{Source: "discord", ExternalID: "ext-linked", UserID: "u-alice", Status: "revoked"},
	})
	activateBundle(t, dir, bytes.Replace(next, []byte(`"bundle_version":1`), []byte(`"bundle_version":2`), 1))
	l.AfterSync(nil)
	requireFlushed(t, l, id, "u-alice")

	// A subsequent relink must create a fresh cache entry rather than reusing
	// the credentials flushed by revocation.
	relinked := bundleWithIdentities(t, []policybundle.Identity{
		{Source: "discord", ExternalID: "ext-linked", UserID: "u-alice", Status: "linked", SubjectToken: "es256-subject-alice"},
	})
	activateBundle(t, dir, bytes.Replace(relinked, []byte(`"bundle_version":1`), []byte(`"bundle_version":3`), 1))
	l.AfterSync(nil)
	fresh := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"discord","external_id":"ext-linked"}`)
	requireHeld(t, l, fresh, "u-alice")
	if got := f.calls(); len(got) != 2 {
		t.Fatalf("I11 calls after relink = %d, want a new load after revocation", len(got))
	}
}

func TestSessionCredentialsLegacyModeNeverFetches(t *testing.T) {
	f := &sessionI11{}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	l := keiruntime.NewLocalPDP(connectorruntime.Config{RuntimeToken: policyTestToken, RuntimeControlPlaneURL: srv.URL}, nil)
	l.SetKeychain(&fakeKeychain{token: "cli-subject-token", userID: "u-1"})
	h := sessionHandler(t, l)
	id := startNamedSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	if err := l.UseCredential(context.Background(), id, "u-1", "github", func(string) error { return nil }); err == nil {
		t.Fatal("legacy mode served a session credential")
	}
	if got := f.calls(); len(got) != 0 {
		t.Fatalf("legacy mode made I11 calls: %v", got)
	}
}
