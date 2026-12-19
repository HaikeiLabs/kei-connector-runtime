package invoke

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/credrelease"
)

func TestReconnectHintFromCredentialRelease(t *testing.T) {
	for _, tc := range []struct{ hint, failure, contains string }{
		{"refresh_unavailable", "RECONNECT_REQUIRED", "Your access expired, and Kei has no permission to renew it."},
		{"refresh_rejected", "RECONNECT_REQUIRED", "The provider refused to renew your access."},
		{"scope_migration_required", "RECONNECT_REQUIRED", "This connector now needs different permissions."},
		{"resource_changed", "RECONNECT_REQUIRED", "This connector now points to a different server."},
		{"max_lifetime_exceeded", "MAX_LIFETIME_EXCEEDED", "This connection reached its time limit."},
		{"secret@example.com token-value", "RECONNECT_REQUIRED", ""},
		{"", "RECONNECT_REQUIRED", ""},
	} {
		t.Run(tc.hint, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{map[string]string{"provider": "gmail", "reason": tc.failure, "reconnect_hint": tc.hint}}})
			}))
			defer srv.Close()
			store := credrelease.NewStore(credrelease.NewClient(srv.URL, "runtime-token", time.Second))
			if err := store.Load(context.Background(), "subject", "subject-token"); err != nil {
				t.Fatal(err)
			}
			err := store.Use(context.Background(), "subject", "gmail", func(string) error { t.Fatal("unexpected credential"); return nil })
			code, reason, _ := CredentialDenial(err)
			if code != "connector_reconnect_required" {
				t.Fatalf("code = %q", code)
			}
			if tc.contains == "" {
				if reason != "the provider connection must be reconnected" {
					t.Fatalf("unexpected reason: %q", reason)
				}
			} else if !strings.Contains(reason, tc.contains) || !strings.Contains(reason, "kei connectors connect") {
				t.Errorf("reason = %q; want explanation and reconnect command", reason)
			}
			if strings.Contains(reason, "secret@example.com") || strings.Contains(reason, "token-value") {
				t.Fatal("untrusted hint leaked")
			}
		})
	}
}
