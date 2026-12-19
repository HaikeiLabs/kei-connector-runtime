package credrelease

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestReconnectHintAcrossReleasePaths(t *testing.T) {
	for _, tc := range []struct{ hint, reason string }{
		{"refresh_unavailable", ReasonReconnectRequired}, {"refresh_rejected", ReasonReconnectRequired},
		{"scope_migration_required", ReasonReconnectRequired}, {"resource_changed", ReasonReconnectRequired},
		{"max_lifetime_exceeded", ReasonMaxLifetimeExceeded}, {"email@example.com token-value", ReasonReconnectRequired}, {"", ReasonReconnectRequired},
	} {
		t.Run(tc.hint, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				failure := map[string]string{"provider": "gmail", "reason": tc.reason, "reconnect_hint": tc.hint}
				if r.URL.Path == ResolvePath {
					_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{failure}})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{"failure": failure})
				}
			}))
			defer srv.Close()
			store := NewStore(NewClient(srv.URL, "runtime-token", time.Second))
			if err := store.Load(context.Background(), "subject", "subject-token"); err != nil {
				t.Fatal(err)
			}
			calls := []func() error{
				func() error {
					return store.Use(context.Background(), "subject", "gmail", func(string) error { t.Fatal("unexpected credential"); return nil })
				},
				func() error {
					return store.UseProvider(context.Background(), "subject", "gmail", func(ProviderCredential) error { t.Fatal("unexpected credential"); return nil })
				},
				func() error {
					return store.UseConnector(context.Background(), "subject", "connector", "resource", func(ConnectorCredential) error { t.Fatal("unexpected credential"); return nil })
				},
			}
			for _, call := range calls {
				err := call()
				var denied *DeniedError
				if !errors.As(err, &denied) || denied.Reason != tc.reason {
					t.Fatalf("denial = %v", err)
				}
				msg := ReconnectMessage(denied.Reason, denied.ReconnectHint)
				if tc.hint == "" || strings.Contains(tc.hint, "@") {
					if msg != "" || denied.ReconnectHint != "" {
						t.Fatal("untrusted hint retained")
					}
				} else if !strings.Contains(msg, "kei connectors connect CONNECTOR_ID --workspace WORKSPACE") {
					t.Fatalf("message = %q", msg)
				}
				if strings.Contains(err.Error(), tc.hint) && tc.hint != "" {
					t.Fatal("hint leaked in error log")
				}
			}
		})
	}
}
