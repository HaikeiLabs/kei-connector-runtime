package runtime_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	connectorruntime "github.com/HaikeiLabs/kei-connector-runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/loginkeychain"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/golang-jwt/jwt/v5"
)

// oneKey is a loginkeychain.KeySource returning one published key for its kid.
type oneKey struct {
	kid string
	pub *ecdsa.PublicKey
}

func (k oneKey) PublicKey(_ context.Context, kid string) (*ecdsa.PublicKey, error) {
	if kid != k.kid {
		return nil, loginkeychain.ErrUnknownKey
	}
	return k.pub, nil
}

func mintLogin(t *testing.T, key *ecdsa.PrivateKey, kid, iss, sub, org string) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"iss":    iss,
		"sub":    sub,
		"aud":    []string{"kei-api"},
		"typ":    "cli",
		"org_id": org,
		"exp":    time.Now().Add(time.Hour).Unix(),
		"iat":    time.Now().Unix(),
	})
	tok.Header["kid"] = kid
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// loginFixtureKeychain builds the real loginkeychain the serve command wires,
// but reads the token from a fixture store and the keys from srv, so it never
// touches this machine's keychain. issuer and org are what serve would pass.
func loginFixtureKeychain(key *ecdsa.PrivateKey, kid, issuer, org, token string) keiruntime.SessionKeychain {
	const loginHost = "api.fixture.example"
	return loginkeychain.New(loginkeychain.Options{
		ServerURL: "https://" + loginHost,
		Issuer:    issuer,
		OrgIDFunc: func() string { return org },
		Keys:      oneKey{kid: kid, pub: &key.PublicKey},
		KeyringGet: func(service, account string) (string, error) {
			if service == "kei" && account == loginHost {
				return token, nil
			}
			return "", context.Canceled // a miss, as the OS keychain reports
		},
	})
}

// newLoginServePDP boots the real serve wiring (a real LocalPDP with a real
// policy bundle), not a fake, with login sessions on and the keychain wired
// exactly as the serve command does.
func newLoginServePDP(t *testing.T, on bool, kc keiruntime.SessionKeychain) (*keiruntime.LocalPDP, *json.RawMessage) {
	t.Helper()
	ids := []policybundle.Identity{
		{Source: "discord", ExternalID: "ext-alice", UserID: "u-alice", Status: "linked", Groups: []string{"members"}},
	}
	dir := t.TempDir()
	activateBundle(t, dir, bundleWithIdentities(t, ids))
	var audit json.RawMessage
	l := keiruntime.NewLocalPDP(connectorruntime.Config{
		RuntimeToken:           policyTestToken,
		RuntimeControlPlaneURL: "https://kei.example",
		RuntimeStateDir:        dir,
		LoginSessions:          on,
	}, func(e json.RawMessage) { audit = append(json.RawMessage(nil), e...) })
	l.SetIdentity(&keiruntime.Identity{
		ID: "inst-fixture-0001", OrgID: "org-fixture-0001", WorkspaceID: strPtr("ws-fixture-0001"), AgentID: "agent-fixture-0001",
	})
	if on {
		l.SetKeychain(kc)
		l.SetLoginSessionChecks(true)
	}
	return l, &audit
}

// TestServeWiringOpensACLISessionFromAKeychainFixture boots the real serve
// wiring and opens a source=cli session from a login token in a keychain
// fixture, then shows a decision stamps the signed-in user with the cli source.
func TestServeWiringOpensACLISessionFromAKeychainFixture(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuer = "https://id.fixture.example"
	token := mintLogin(t, key, "kid-1", issuer, "u-alice", "org-fixture-0001")
	l, audit := newLoginServePDP(t, true, loginFixtureKeychain(key, "kid-1", issuer, "org-fixture-0001", token))
	h := l.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })

	rec := putSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("open cli session = %d %s, want 201", rec.Code, rec.Body.String())
	}
	var opened struct {
		SessionID string `json:"session_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &opened); err != nil || opened.SessionID == "" {
		t.Fatalf("no session id: %v %s", err, rec.Body.String())
	}

	// A decision in that session names the signed-in user with the cli source.
	sessionRequest(h, http.MethodPost, "/v1/authorize", opened.SessionID, `{"schema":"kei.authorize-request/v1","tool":"web_search"}`)
	var a struct {
		InvokingSubject string `json:"invoking_subject"`
		SubjectSource   string `json:"subject_source"`
	}
	if err := json.Unmarshal(*audit, &a); err != nil {
		t.Fatalf("no audit event: %v", err)
	}
	if a.InvokingSubject != "user:u-alice" || a.SubjectSource != "cli" {
		t.Fatalf("audit invoking_subject=%q subject_source=%q, want user:u-alice/cli: %s", a.InvokingSubject, a.SubjectSource, *audit)
	}
}

// TestServeWiringRefusesANonMemberWithAClearReason covers brief point 4/5: a
// signed-in user who is not a workspace member cannot open a session, and the
// reason says so.
func TestServeWiringRefusesANonMemberWithAClearReason(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const issuer = "https://id.fixture.example"
	token := mintLogin(t, key, "kid-1", issuer, "u-ghost", "org-fixture-0001")
	l, _ := newLoginServePDP(t, true, loginFixtureKeychain(key, "kid-1", issuer, "org-fixture-0001", token))
	h := l.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })

	rec := putSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-member open = %d %s, want 403", rec.Code, rec.Body.String())
	}
	if body := rec.Body.String(); !contains(body, "not a member of this workspace") || !contains(body, "kei login") {
		t.Fatalf("reason does not guide the user: %s", body)
	}
}

// TestServeWiringOffLeavesTheCLISourceUnavailable covers brief point 2/9: with
// the setting off, opening a cli session is refused exactly as before, and no
// login keychain is wired.
func TestServeWiringOffLeavesTheCLISourceUnavailable(t *testing.T) {
	l, _ := newLoginServePDP(t, false, nil)
	h := l.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	rec := putSession(t, h, `{"schema":"kei.session/v2","source":"cli"}`)
	if rec.Code != http.StatusBadRequest || !contains(rec.Body.String(), "cli source not available") {
		t.Fatalf("with the setting off, cli open = %d %s, want 400 cli-source-not-available", rec.Code, rec.Body.String())
	}
}

func contains(s, sub string) bool { return len(s) >= len(sub) && indexOf(s, sub) >= 0 }

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

var _ = pdp.StatusLinked
