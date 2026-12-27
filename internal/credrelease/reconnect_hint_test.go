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
				msg := ReconnectMessage(denied.Reason, denied.ReconnectHint, "")
				if tc.hint == "" || strings.Contains(tc.hint, "@") {
					if msg != "" || denied.ReconnectHint != "" {
						t.Fatal("untrusted hint retained")
					}
				} else if !strings.Contains(msg, "kei connectors connect <id> --workspace \"<workspace name>\"") {
					t.Fatalf("message = %q", msg)
				}
				if strings.Contains(err.Error(), tc.hint) && tc.hint != "" {
					t.Fatal("hint leaked in error log")
				}
			}
		})
	}
}

func TestReconnectHintIdentifiers(t *testing.T) {
	const connector = "11111111-1111-4111-8111-111111111111"
	for _, tc := range []struct{ connector, want string }{
		{connector, `kei connectors connect ` + connector + ` --workspace "<workspace name>"`},
		{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", `kei connectors connect AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA --workspace "<workspace name>"`},
		{"person@example.com", `kei connectors connect <id> --workspace "<workspace name>"`},
	} {
		got := ReconnectMessage(ReasonReconnectRequired, "refresh_rejected", tc.connector)
		if got != "The provider refused to renew your access. To reconnect, run: "+tc.want {
			t.Errorf("message = %q", got)
		}
	}
}

func TestReconnectHintStoredAfterFailedRefetch(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{"credentials": []any{map[string]string{"provider": "gmail", "access_token": "fixture-token", "token_type": "Bearer"}}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"failures": []any{map[string]string{"provider": "gmail", "reason": "RECONNECT_REQUIRED", "reconnect_hint": "refresh_rejected"}}})
	}))
	defer srv.Close()
	store := NewStore(NewClient(srv.URL, "runtime-token", time.Second))
	if err := store.Load(context.Background(), "subject", "subject-token"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		err := store.Use(context.Background(), "subject", "gmail", func(string) error { return ErrProviderUnauthorized })
		var denied *DeniedError
		if !errors.As(err, &denied) || denied.Reason != ReasonReconnectRequired || denied.ReconnectHint != "refresh_rejected" {
			t.Fatalf("use %d denial = %#v", i, denied)
		}
	}
	// The first use refetches once after the provider 401; the second use
	// resolves the recorded connectable denial once more before denying.
	if calls != 3 {
		t.Fatalf("requests = %d, want 3", calls)
	}
}

func TestReconnectHintUnknownAccountModel(t *testing.T) {
	for _, model := range []string{"", "domain_delegation", "unknown"} {
		if got := ReconnectMessageForAccount(ReasonReconnectRequired, "refresh_rejected", "", model); got != "" {
			t.Fatalf("model %q: got %q", model, got)
		}
	}
}
