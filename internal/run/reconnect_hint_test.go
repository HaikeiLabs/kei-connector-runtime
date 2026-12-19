package run

import (
	"context"
	"strings"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
	"testing"
)

func TestReconnectHintRunClient(t *testing.T) {
	for _, code := range []string{"connector_not_connected", "connector_reconnect_required"} {
		for _, tc := range []struct{ reason, want string }{
			{"A newer daemon has a different helpful explanation.", "A newer daemon has a different helpful explanation."},
			{"the provider connection must be reconnected", "the provider connection must be reconnected"},
			{"", "the session subject must (re)connect this provider"},
			{"bad\x1b[31m", "the session subject must (re)connect this provider"},
			{strings.Repeat("x", 1025), "the session subject must (re)connect this provider"},
		} {
			var out strings.Builder
			if n := finishRun(runDone{Schema: daemonStreamSchema, Decision: "deny", ReasonCode: code, Reason: tc.reason}, &out); n != 1 || !strings.Contains(out.String(), tc.want) {
				t.Fatalf("output = %q exit = %d", out.String(), n)
			}
		}
	}
}

func TestReconnectHintRunIdentifiesFailedReference(t *testing.T) {
	const first = "11111111-1111-4111-8111-111111111111"
	const second = "22222222-2222-4222-8222-222222222222"
	const workspace = "33333333-3333-4333-8333-333333333333"
	d := Daemon{UseCredential: func(_ context.Context, _, _, provider string, fn func(string) error) error {
		if provider == "second" {
			return &credrelease.DeniedError{Reason: credrelease.ReasonReconnectRequired, ReconnectHint: "refresh_rejected"}
		}
		return fn("held")
	}}
	refs := []resolvedRef{{ref: connectorCredentialRef{connectorID: first}, provider: "first", workspaceID: workspace}, {ref: connectorCredentialRef{connectorID: second}, provider: "second", workspaceID: workspace}}
	err := d.withCredentials(context.Background(), "session", "subject", refs, nil, func([]string, []string) { t.Fatal("unexpected spawn") })
	_, reason, _ := invoke.CredentialDenial(err)
	if !strings.Contains(reason, "kei connectors connect "+second+" --workspace "+workspace) || strings.Contains(reason, first) {
		t.Fatalf("reason = %q", reason)
	}
}
