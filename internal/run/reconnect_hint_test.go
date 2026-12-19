package run

import (
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
)

func TestReconnectHintRunClient(t *testing.T) {
	for _, tc := range []struct {
		reason string
		want   string
	}{
		{credrelease.ReconnectMessage(credrelease.ReasonReconnectRequired, "refresh_rejected"), "provider rejected"},
		{"secret@example.com kei connectors connect token-value", "the session subject must (re)connect this provider"},
		{"", "the session subject must (re)connect this provider"},
	} {
		var out strings.Builder
		if code := finishRun(runDone{Schema: daemonStreamSchema, Decision: "deny", ReasonCode: "connector_reconnect_required", Reason: tc.reason}, &out); code != 1 {
			t.Fatalf("exit = %d", code)
		}
		if !strings.Contains(out.String(), tc.want) || strings.Contains(out.String(), "secret@example.com") || strings.Contains(out.String(), "token-value") {
			t.Fatalf("output = %q", out.String())
		}
	}
}
