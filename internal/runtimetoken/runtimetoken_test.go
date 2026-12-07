package runtimetoken

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const (
	placeholder = "openshell:resolve:env:v7_KEI_RUNTIME_TOKEN"
	liveToken   = "kh_live_fake_token_for_tests_1234567890"
)

func TestValidate(t *testing.T) {
	handle := strings.Repeat("0a", 32)
	tests := []struct {
		name, source, token string
		ok                  bool
	}{
		{"default accepts a live token", "", liveToken, true},
		{"default refuses an empty token", "", "", false},
		{"default refuses a short token", "", "kh_live_short", false},
		{"default refuses a placeholder", "", placeholder, false},

		{"openshell accepts a revisioned placeholder", "openshell", placeholder, true},
		{"openshell accepts the largest revision", "openshell", "openshell:resolve:env:v18446744073709551615_KEI_RUNTIME_TOKEN", true},
		{"openshell accepts a stable handle", "openshell", "openshell:resolve:env:s" + handle + "_KEI_RUNTIME_TOKEN", true},
		{"openshell accepts the unrevisioned form", "openshell", "openshell:resolve:env:KEI_RUNTIME_TOKEN", true},

		{"openshell refuses a live token", "openshell", liveToken, false},
		{"openshell refuses an empty token", "openshell", "", false},
		{"openshell refuses another variable", "openshell", "openshell:resolve:env:v7_GITHUB_TOKEN", false},
		{"openshell refuses a bare prefix", "openshell", "openshell:resolve:env:", false},
		{"openshell refuses an empty revision", "openshell", "openshell:resolve:env:v_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses revision zero", "openshell", "openshell:resolve:env:v0_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses a signed revision", "openshell", "openshell:resolve:env:v+7_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses a revision over 64 bits", "openshell", "openshell:resolve:env:v18446744073709551616_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses a short handle", "openshell", "openshell:resolve:env:sabc_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses an upper-case handle", "openshell", "openshell:resolve:env:s" + strings.ToUpper(handle) + "_KEI_RUNTIME_TOKEN", false},
		{"openshell refuses colon separators", "openshell", "openshell:resolve:env:v1:KEI_RUNTIME_TOKEN:0123abcd", false},
		{"openshell refuses a live token appended", "openshell", placeholder + liveToken, false},
		{"openshell refuses a live token prepended", "openshell", liveToken + placeholder, false},
		{"openshell refuses a trailing newline", "openshell", placeholder + "\n", false},
		{"openshell refuses a leading space", "openshell", " " + placeholder, false},
		{"openshell refuses a bearer prefix", "openshell", "Bearer " + placeholder, false},

		{"unknown source refuses a live token", "vault", liveToken, false},
		{"unknown source refuses a placeholder", "vault", placeholder, false},
		{"the source is case-sensitive", "OpenShell", placeholder, false},
		{"the source is not trimmed", "openshell ", placeholder, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := Validate(tt.source, tt.token)
			if (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
			if err != nil && len(tt.token) > 0 && strings.Contains(err.Error(), tt.token) {
				t.Fatalf("error carries the token: %v", err)
			}
		})
	}
}

// Go's client keeps Authorization on a redirect to the same host (any port or
// path) or a subdomain, so a placeholder client must not follow any redirect.
func TestHTTPClientRedirects(t *testing.T) {
	for _, tt := range []struct {
		name, token string
		wantFollow  bool
	}{
		{"a placeholder never follows", placeholder, false},
		{"a live token follows as before", liveToken, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			followed := false
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/target" {
					followed = true
					return
				}
				http.Redirect(w, r, "/target", http.StatusTemporaryRedirect)
			}))
			defer srv.Close()
			req, err := http.NewRequest(http.MethodGet, srv.URL+"/start", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tt.token)
			resp, err := NewHTTPClient(5 * time.Second).Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if followed != tt.wantFollow {
				t.Fatalf("followed = %v, want %v", followed, tt.wantFollow)
			}
			if !tt.wantFollow && resp.StatusCode != http.StatusTemporaryRedirect {
				t.Fatalf("status = %d, want the redirect itself", resp.StatusCode)
			}
		})
	}
}

func TestHTTPClientKeepsTheRedirectLimit(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Redirect(w, r, "/again", http.StatusFound)
	}))
	defer srv.Close()
	if _, err := NewHTTPClient(5 * time.Second).Get(srv.URL); err == nil || requests != 10 {
		t.Fatalf("err = %v after %d requests, want an error after net/http's 10", err, requests)
	}
}

func TestSetSocketAuthorization(t *testing.T) {
	for token, want := range map[string]string{liveToken: "Bearer " + liveToken, placeholder: ""} {
		req := httptest.NewRequest(http.MethodGet, "http://unix/v1/session", nil)
		SetSocketAuthorization(req, token)
		if got := req.Header.Get("Authorization"); got != want {
			t.Fatalf("Authorization = %q, want %q", got, want)
		}
	}
}
