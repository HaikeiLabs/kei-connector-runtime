package runtime

import (
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/pdp"
)

// The socket route records how a decision's subject was bound, and the
// collector re-encodes each spool line through DecisionEvent. A field missing
// from that type is dropped without an error, so check the flush body itself.
func TestCollectorForwardsSubjectSource(t *testing.T) {
	l := &LocalPDP{Sessions: pdp.NewSessions()}
	for _, source := range []string{
		pdp.SubjectSourceCLI, pdp.SubjectSourceLinkedIdentity, pdp.SubjectSourceInstallationOwner,
		pdp.SubjectSourceServicePrincipal, pdp.SubjectSourceUnauthenticated,
	} {
		subject := "user:u-1"
		if source == pdp.SubjectSourceUnauthenticated {
			subject = UnauthenticatedSubject
		}
		line := l.decisionEventJSON(socketAuthorizeRequest{Schema: authorizeRequestSchema, Tool: "web_search"}, "sess-1",
			pdp.Decision{Allow: true, AuditSubject: subject, AuditSubjectSource: source}, "")
		rec := flushBody(t, []DecisionEvent{parseSpoolLine(t, line)})[0]
		if got, want := string(rec["subject_source"]), `"`+source+`"`; got != want {
			t.Errorf("flush body subject_source = %s, want %s", got, want)
		}
	}
}

// An unknown source is omitted, not sent empty: the catalog records it as
// unknown.
func TestCollectorOmitsUnknownSubjectSource(t *testing.T) {
	l := &LocalPDP{Sessions: pdp.NewSessions()}
	line := l.decisionEventJSON(socketAuthorizeRequest{Schema: authorizeRequestSchema, Tool: "web_search"}, "sess-1",
		pdp.Decision{Allow: true, AuditSubject: "user:u-1"}, "")
	if got, sent := flushBody(t, []DecisionEvent{parseSpoolLine(t, line)})[0]["subject_source"]; sent {
		t.Fatalf("flush body subject_source = %s, want it omitted", got)
	}
}
