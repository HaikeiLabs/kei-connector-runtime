package runtime

import (
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/loginkeychain"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// SetLoginSessionChecks turns on the per-decision end-conditions for cli login
// sessions. The serve command calls it, beside SetKeychain, only when login
// sessions are on; with it off every decision is exactly as before.
func (l *LocalPDP) SetLoginSessionChecks(on bool) { l.loginSessions = on }

// loginSessionEndReason reports why a cli login session must no longer be used,
// or ended=false when it may continue. It is checked on every decision: the
// login token must not have expired (from the token's own exp), the user must
// not have logged out (the keychain must still hold that same token), and the
// signed-in user must be present. While the bundle does not yet list every
// member, a user who is gone and one who was never listed cannot be told
// apart, so both are denied with the same reason.
func loginSessionEndReason(now time.Time, sub pdp.Subject, currentToken func() (string, error), userPresent func(userID string) bool) (code pdp.ReasonCode, reason string, ended bool) {
	if sub.Source != "cli" || sub.SubjectKind == "service_principal" {
		return "", "", false
	}
	if exp, ok := loginkeychain.ExpiryOf(sub.Token); ok && !now.Before(exp) {
		return pdp.ReasonSessionRevalidationRequired, "the login session has expired; run kei login to sign in again", true
	}
	if cur, err := currentToken(); err != nil || cur != sub.Token {
		return pdp.ReasonSessionRevalidationRequired, "the signed-in user has logged out; run kei login to sign in again", true
	}
	if !userPresent(sub.UserID) {
		return pdp.ReasonSubjectUnlinked, "the signed-in user is not a member of this workspace; ask an administrator to add you, then run kei login", true
	}
	return "", "", false
}

// loginSessionDenial applies the login end-conditions to one decision. When a
// condition holds it ends the session (freeing its credentials) and returns a
// deny; otherwise it returns ended=false and the decision proceeds as usual. It
// is a no-op unless login sessions are on and a keychain is wired, so every
// other decision is unchanged.
func (l *LocalPDP) loginSessionDenial(now time.Time, sessionID string, sub pdp.Subject, userPresent func(userID string) bool) (pdp.Decision, bool) {
	if !l.loginSessions || l.keychain == nil {
		return pdp.Decision{}, false
	}
	code, reason, ended := loginSessionEndReason(now, sub, l.keychain.Token, userPresent)
	if !ended {
		return pdp.Decision{}, false
	}
	l.Sessions.EndID(sessionID)
	l.flushSession(sessionID)
	return pdp.Decision{ReasonCode: code, DenySource: "identity", Reason: reason, BundleState: "ready"}, true
}

// sweepLoginSessions ends login sessions whose token has expired or whose user
// has logged out, without waiting for the next decision. It runs on the policy
// refresh tick (the short interval); membership changes are handled by
// reconciliation. It is a no-op unless login sessions are on.
func (l *LocalPDP) sweepLoginSessions() {
	if !l.loginSessions || l.keychain == nil {
		return
	}
	cur, tokErr := l.keychain.Token()
	now := time.Now().UTC()
	for _, id := range l.Sessions.RevokeIf(func(sub pdp.Subject) bool {
		if sub.Source != "cli" || sub.SubjectKind == "service_principal" {
			return false
		}
		if exp, ok := loginkeychain.ExpiryOf(sub.Token); ok && !now.Before(exp) {
			return true
		}
		return tokErr != nil || cur != sub.Token
	}) {
		l.flushSession(id)
	}
}
