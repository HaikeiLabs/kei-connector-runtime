package runtime

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticsConfigIsSocketOnlyAndUsesFreshIdentityCache(t *testing.T) {
	local := &LocalPDP{}
	local.identity.Store(&Identity{
		FirstPartyDiagnosticsEnabled: true,
		DiagnosticsPolicyFetchedAt:   time.Now().UTC(),
	})
	request := httptest.NewRequest(http.MethodGet, "/v1/diagnostics/config", nil)
	response := httptest.NewRecorder()
	handler := local.NewSocketHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("socket config status = %d, body=%s", response.Code, response.Body.String())
	}
	var policy map[string]bool
	if err := json.Unmarshal(response.Body.Bytes(), &policy); err != nil {
		t.Fatal(err)
	}
	if !policy["first_party_diagnostics_enabled"] {
		t.Fatalf("fresh enabled policy = %v", policy)
	}

	local.identity.Store(&Identity{
		FirstPartyDiagnosticsEnabled: true,
		DiagnosticsPolicyFetchedAt:   time.Now().Add(-firstPartyDiagnosticsPolicyMaxAge - time.Second),
	})
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if err := json.Unmarshal(response.Body.Bytes(), &policy); err != nil {
		t.Fatal(err)
	}
	if policy["first_party_diagnostics_enabled"] {
		t.Fatal("expired cached policy remained enabled")
	}

	public := local.NewHandler(http.NotFoundHandler(), func() error { return nil }, func(*http.Request) bool { return true })
	response = httptest.NewRecorder()
	public.ServeHTTP(response, request)
	if response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "404 page not found") {
		t.Fatalf("TCP handler exposed socket-only diagnostics config: status=%d body=%q", response.Code, response.Body.String())
	}
}

func TestDiagnosticsConfigMissingCacheFailsClosed(t *testing.T) {
	local := &LocalPDP{}
	if local.FirstPartyDiagnosticsEnabled() {
		t.Fatal("missing identity cache enabled diagnostics")
	}
	local.identity.Store(&Identity{FirstPartyDiagnosticsEnabled: true})
	if local.FirstPartyDiagnosticsEnabled() {
		t.Fatal("cache without a fetch timestamp enabled diagnostics")
	}
}
