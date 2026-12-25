package run

import (
	"context"
	"fmt"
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
	d := Daemon{UseCredential: func(_ context.Context, _, _, provider string, fn func(string) error) error {
		if provider == "second" {
			return &credrelease.DeniedError{Reason: credrelease.ReasonReconnectRequired, ReconnectHint: "refresh_rejected"}
		}
		return fn("held")
	}}
	refs := []resolvedRef{{ref: connectorCredentialRef{connectorID: first}, provider: "first"}, {ref: connectorCredentialRef{connectorID: second}, provider: "second"}}
	err := d.withCredentials(context.Background(), "session", "subject", refs, nil, func([]string, []string) { t.Fatal("unexpected spawn") })
	_, reason, _ := invoke.CredentialDenial(err)
	if !strings.Contains(reason, "kei connectors connect "+second+` --workspace "<workspace name>"`) || strings.Contains(reason, first) {
		t.Fatalf("reason = %q", reason)
	}
}

// A run reports each connector whose credential it could use, or the one it
// could not.
func TestRunReportsCredentialResult(t *testing.T) {
	rig := newRunDescriptorRig(t)
	rig.grant.Connector.CredentialSource, rig.grant.Connector.AccountModel = "oauth", "per_user"
	rig.grant.Connector.Provider, rig.grant.Provider = "gmail", "gmail"
	var useErr error
	rig.daemon.UseCredential = func(_ context.Context, _, _, _ string, fn func(string) error) error {
		if useErr != nil {
			return useErr
		}
		return fn("token-value")
	}
	var got []string
	rig.daemon.ReportCredential = func(subject, connectorID, _ string, err error) {
		got = append(got, fmt.Sprintf("%s %s ok=%t", subject, connectorID, err == nil))
	}
	env := []string{"PATH=/usr/bin:/bin", "API_KEY=kei://connectors/" + runDescriptorConnector + "/token"}
	for _, err := range []error{&credrelease.DeniedError{Reason: "NOT_CONNECTED"}, nil} {
		useErr = err
		rig.daemon.Authorize = func(context.Context, invoke.DaemonCall) (invoke.Grant, error) { return rig.grant, nil }
		out := rig.runWith([]string{"/usr/bin/true"}, env)
		if (out.done.Decision == "allow") != (err == nil) {
			t.Fatalf("done = %+v with error %v", out.done, err)
		}
	}
	want := "user-378 " + runDescriptorConnector + " ok=false,user-378 " + runDescriptorConnector + " ok=true"
	if strings.Join(got, ",") != want {
		t.Fatalf("results = %v, want %s", got, want)
	}
}
