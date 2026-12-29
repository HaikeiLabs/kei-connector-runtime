package runtime

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// cliToken builds a minimal unsigned-looking token whose payload carries the
// given exp, enough for ExpiryOf. The signature is never checked here.
func cliToken(exp time.Time) string {
	payload, _ := json.Marshal(map[string]any{"sub": "u-login", "exp": exp.Unix()})
	return "h." + base64.RawURLEncoding.EncodeToString(payload) + ".s"
}

// stubKeychain is a SessionKeychain whose Token the test controls.
type stubKeychain struct {
	token string
	err   error
}

func (k stubKeychain) Token() (string, error)                         { return k.token, k.err }
func (k stubKeychain) Verify(context.Context, string) (string, error) { return "", nil }

func userAlways(string) bool { return true }
func userNever(string) bool  { return false }

func TestLoginSessionEndReason(t *testing.T) {
	now := time.Now()
	live := cliToken(now.Add(time.Hour))
	tokenFn := func(tok string, err error) func() (string, error) {
		return func() (string, error) { return tok, err }
	}
	cases := []struct {
		name        string
		sub         pdp.Subject
		currentTok  func() (string, error)
		userPresent func(string) bool
		wantEnded   bool
		wantCode    pdp.ReasonCode
	}{
		{"not a cli session is ignored",
			pdp.Subject{Source: "chat", Token: live}, tokenFn(live, nil), userAlways, false, ""},
		{"a cli service principal is ignored",
			pdp.Subject{Source: "cli", SubjectKind: "service_principal", Token: live}, tokenFn(live, nil), userAlways, false, ""},
		{"a live login session continues",
			pdp.Subject{Source: "cli", UserID: "u-login", Token: live}, tokenFn(live, nil), userAlways, false, ""},
		{"an expired token ends it",
			pdp.Subject{Source: "cli", UserID: "u-login", Token: cliToken(now.Add(-time.Minute))}, tokenFn(live, nil), userAlways, true, pdp.ReasonSessionRevalidationRequired},
		{"logout (no token in the keychain) ends it",
			pdp.Subject{Source: "cli", UserID: "u-login", Token: live}, tokenFn("", errors.New("no token")), userAlways, true, pdp.ReasonSessionRevalidationRequired},
		{"a different token in the keychain ends it",
			pdp.Subject{Source: "cli", UserID: "u-login", Token: live}, tokenFn("another-token", nil), userAlways, true, pdp.ReasonSessionRevalidationRequired},
		{"a user absent from the bundle ends it",
			pdp.Subject{Source: "cli", UserID: "u-login", Token: live}, tokenFn(live, nil), userNever, true, pdp.ReasonSubjectUnlinked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code, reason, ended := loginSessionEndReason(now, tc.sub, tc.currentTok, tc.userPresent)
			if ended != tc.wantEnded {
				t.Fatalf("ended = %v, want %v", ended, tc.wantEnded)
			}
			if ended {
				if code != tc.wantCode {
					t.Fatalf("code = %q, want %q", code, tc.wantCode)
				}
				if reason == "" {
					t.Fatal("an ended session must carry a non-empty reason")
				}
			}
		})
	}
}

// TestLoginSessionDenialEndsTheSession proves the assembler removes the session
// and denies when a login end-condition holds, and only when the setting is on.
func TestLoginSessionDenialEndsTheSession(t *testing.T) {
	now := time.Now()
	expired := pdp.Subject{Source: "cli", UserID: "u-login", Status: pdp.StatusLinked, Token: cliToken(now.Add(-time.Minute))}

	// Setting off: no gate even with a keychain and an expired token.
	off := NewLocalPDP(nil, nil)
	off.SetKeychain(stubKeychain{token: "irrelevant"})
	idOff, err := off.Sessions.Create(expired)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, ended := off.loginSessionDenial(now, idOff, expired, userAlways); ended {
		t.Fatal("the gate fired while the setting is off")
	}
	if _, ok := off.Sessions.Get(idOff); !ok {
		t.Fatal("the session was ended while the setting is off")
	}

	// Setting on: the expired login session is ended and denied.
	on := NewLocalPDP(nil, nil)
	on.SetKeychain(stubKeychain{token: "irrelevant"})
	on.SetLoginSessionChecks(true)
	id, err := on.Sessions.Create(expired)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	d, ended := on.loginSessionDenial(now, id, expired, userAlways)
	if !ended {
		t.Fatal("the gate did not fire for an expired login session with the setting on")
	}
	if d.Allow || d.ReasonCode != pdp.ReasonSessionRevalidationRequired {
		t.Fatalf("decision = %+v, want a deny with session_revalidation_required", d)
	}
	if _, ok := on.Sessions.Get(id); ok {
		t.Fatal("the expired login session was not ended")
	}
}

// TestSweepLoginSessionsEndsExpiredAndLoggedOut proves the interval sweep ends
// a login session whose token expired or whose keychain token is gone, leaves a
// live one, and is a no-op with the setting off.
func TestSweepLoginSessionsEndsExpiredAndLoggedOut(t *testing.T) {
	live := cliToken(time.Now().Add(time.Hour))

	build := func(on bool, keychainTok string, keychainErr error) (*LocalPDP, string, string, string) {
		l := NewLocalPDP(nil, nil)
		l.SetKeychain(stubKeychain{token: keychainTok, err: keychainErr})
		if on {
			l.SetLoginSessionChecks(true)
		}
		liveID, _ := l.Sessions.Create(pdp.Subject{Source: "cli", UserID: "u-live", Status: pdp.StatusLinked, Token: live})
		expiredID, _ := l.Sessions.Create(pdp.Subject{Source: "cli", UserID: "u-exp", Status: pdp.StatusLinked, Token: cliToken(time.Now().Add(-time.Minute))})
		otherID, _ := l.Sessions.Create(pdp.Subject{Source: "chat", UserID: "u-chat", Status: pdp.StatusLinked})
		return l, liveID, expiredID, otherID
	}

	linked := func(l *LocalPDP, id string) bool {
		sub, ok := l.Sessions.Get(id)
		return ok && sub.Status == pdp.StatusLinked
	}

	// Setting on, keychain still holds the live token: expired ends, live stays.
	l, liveID, expiredID, otherID := build(true, live, nil)
	l.sweepLoginSessions()
	if linked(l, expiredID) {
		t.Fatal("sweep did not end an expired login session")
	}
	if !linked(l, liveID) {
		t.Fatal("sweep ended a live login session")
	}
	if !linked(l, otherID) {
		t.Fatal("sweep ended a non-login session")
	}

	// Logout: the keychain no longer holds the token, so even the live one ends.
	l2, liveID2, _, _ := build(true, "", errors.New("no token"))
	l2.sweepLoginSessions()
	if linked(l2, liveID2) {
		t.Fatal("sweep did not end a login session after logout")
	}

	// Setting off: the sweep does nothing.
	l3, _, expiredID3, _ := build(false, live, nil)
	l3.sweepLoginSessions()
	if !linked(l3, expiredID3) {
		t.Fatal("sweep ran while the setting is off")
	}
}
