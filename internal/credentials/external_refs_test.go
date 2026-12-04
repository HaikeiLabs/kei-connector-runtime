package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// External credential locations are validated in the customer secret store.

const (
	extConnectorA = "00000000-0000-4000-8000-00000000a001"
	extConnectorB = "00000000-0000-4000-8000-00000000b002"
	extRefA       = "aws-secrets-manager://us-east-1/customer/crm/api-key"
	extRefB       = "aws-secrets-manager://us-east-1/customer/billing/api-key"
	extSecret     = "super-secret-external-value"
)

type externalRefsCatalog struct {
	pages  map[string]externalCredentialRefsPage // keyed by page_token
	status int
	calls  int
	paths  []string
	auths  []string
}

func (c *externalRefsCatalog) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls++
		c.paths = append(c.paths, r.Method+" "+r.URL.Path)
		c.auths = append(c.auths, r.Header.Get("Authorization"))
		if c.status != 0 {
			w.WriteHeader(c.status)
			return
		}
		page, ok := c.pages[r.URL.Query().Get("page_token")]
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		for i := range page.Refs {
			page.Refs[i].CredentialSource = "reference"
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// refStore is a secrets.Store whose Validate succeeds only for known refs.
type refStore struct {
	known     map[string]bool
	validated []string
	gets      int
}

func (s *refStore) Get(context.Context, string, string) (*string, error) {
	s.gets++
	v := extSecret
	return &v, nil
}
func (s *refStore) Put(context.Context, string, string, string) error { return errors.New("read-only") }
func (s *refStore) Delete(context.Context, string, string) error      { return errors.New("read-only") }
func (s *refStore) Validate(_ context.Context, _ string, ref string) error {
	s.validated = append(s.validated, ref)
	if s.known[ref] {
		return nil
	}
	return errors.New("not found")
}

func externalConfig(t *testing.T, url string) Config {
	t.Helper()
	return Config{
		ControlPlaneURL: url,
		RuntimeToken:    "runtime-token",
		Timeout:         5 * time.Second,
		SecretsBackend:  "aws-secrets-manager",
	}
}

func TestExternalCredentialRefsClientPaginates(t *testing.T) {
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"":   {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: extRefA, Status: "pending"}}, NextPageToken: "p2"},
		"p2": {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorB, Field: "api_key", CredentialRef: extRefB, Status: "active"}}},
	}}
	srv := catalog.server(t)
	refs, listed, err := newExternalRefsClient(srv.URL, time.Second).ListExternalCredentialRefs(context.Background(), "runtime-token")
	if err != nil || !listed {
		t.Fatalf("listed=%v err=%v", listed, err)
	}
	if len(refs) != 2 || refs[0].ConnectorID != extConnectorA || refs[1].ConnectorID != extConnectorB || refs[1].Status != "active" {
		t.Fatalf("refs = %+v", refs)
	}
	for i, p := range catalog.paths {
		if p != "GET /api/v1/runtime/connector-credential-locations" || catalog.auths[i] != "Bearer runtime-token" {
			t.Fatalf("request %d = %q auth %q", i, p, catalog.auths[i])
		}
	}
	if catalog.calls != 2 {
		t.Fatalf("calls = %d, want 2", catalog.calls)
	}
}

func TestExternalCredentialRefsClientTreats404AsNoRefs(t *testing.T) {
	catalog := &externalRefsCatalog{status: http.StatusNotFound}
	refs, listed, err := newExternalRefsClient(catalog.server(t).URL, time.Second).ListExternalCredentialRefs(context.Background(), "runtime-token")
	if err != nil || listed || len(refs) != 0 {
		t.Fatalf("refs=%v listed=%v err=%v", refs, listed, err)
	}
}

func TestExternalCredentialRefsClientFailsOnServerError(t *testing.T) {
	catalog := &externalRefsCatalog{status: http.StatusInternalServerError}
	if _, _, err := newExternalRefsClient(catalog.server(t).URL, time.Second).ListExternalCredentialRefs(context.Background(), "runtime-token"); err == nil {
		t.Fatal("want an error for a 500")
	}
}

func TestResolveExternalRefsValidatesReference(t *testing.T) {
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"": {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: extRefA, Status: "pending"}}},
	}}
	cfg := externalConfig(t, catalog.server(t).URL)
	store := &refStore{known: map[string]bool{extRefA: true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Listed || len(out.Resolved) != 1 || out.Resolved[0] != extConnectorA || len(out.Unresolved) != 0 {
		t.Fatalf("output = %+v", out)
	}
	if store.gets != 0 {
		t.Fatalf("resolve read the secret value %d times; it must only validate", store.gets)
	}
}

func TestResolveExternalRefsAcceptsABareAWSSecretName(t *testing.T) {
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"": {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: "customer/crm/api-key", Status: "pending"}}},
	}}
	cfg := externalConfig(t, catalog.server(t).URL)
	store := &refStore{known: map[string]bool{"aws-secrets-manager:///customer/crm/api-key": true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil || len(out.Resolved) != 1 {
		t.Fatalf("out=%+v err=%v validated=%v", out, err, store.validated)
	}
}

func TestResolveExternalRefsNeverEmitsTheSecretValue(t *testing.T) {
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"": {Refs: []ExternalCredentialRef{
			{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: extRefA, Status: "pending"},
			{ConnectorID: extConnectorB, Field: "api_key", CredentialRef: extRefB, Status: "pending"},
		}},
	}}
	cfg := externalConfig(t, catalog.server(t).URL)
	store := &refStore{known: map[string]bool{extRefA: true}}
	stderr := captureStderr(t, func() {
		out, err := ResolveExternalRefs(context.Background(), cfg, store)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(out)
		if strings.Contains(string(data), extSecret) || strings.Contains(string(data), extRefA) {
			t.Fatalf("output leaks a value or ref: %s", data)
		}
	})
	if strings.Contains(stderr, extSecret) {
		t.Fatal("stderr contains the secret value")
	}
}

func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	fn()
	_ = w.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(r)
	return buf.String()
}

const (
	azureVaultURL  = "https://acme.vault.azure.net"
	azureBareName  = "crm-api-key"
	azureQualified = azureVaultURL + "/secrets/" + azureBareName
)

func azureCatalog(t *testing.T, names ...string) *externalRefsCatalog {
	t.Helper()
	ids := []string{extConnectorA, extConnectorB}
	page := externalCredentialRefsPage{}
	for i, name := range names {
		page.Refs = append(page.Refs, ExternalCredentialRef{ConnectorID: ids[i], Field: "api_key", CredentialRef: name, Status: "pending"})
	}
	return &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{"": page}}
}

func TestResolveExternalRefsQualifiesABareAzureNameWithTheVaultURL(t *testing.T) {
	t.Setenv("KEI_SECRETS_AZURE_VAULT_URL", azureVaultURL)
	cfg := externalConfig(t, azureCatalog(t, azureBareName).server(t).URL)
	cfg.SecretsBackend = "azure-key-vault"
	store := &refStore{known: map[string]bool{azureQualified: true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil || len(out.Resolved) != 1 {
		t.Fatalf("out=%+v err=%v validated=%v", out, err, store.validated)
	}
}

func TestResolveExternalRefsWarnsOnceWithoutAnAzureVaultURL(t *testing.T) {
	t.Setenv("KEI_SECRETS_AZURE_VAULT_URL", "")
	cfg := externalConfig(t, azureCatalog(t, azureBareName, "billing-api-key").server(t).URL)
	cfg.SecretsBackend = "azure-key-vault"
	store := &refStore{known: map[string]bool{azureQualified: true}}
	var out *ExternalRefsOutput
	stderr := captureStderr(t, func() {
		var err error
		if out, err = ResolveExternalRefs(context.Background(), cfg, store); err != nil {
			t.Fatal(err)
		}
	})
	if len(out.Resolved) != 0 || len(out.Unresolved) != 2 || len(store.validated) != 0 {
		t.Fatalf("out=%+v validated=%v", out, store.validated)
	}
	if strings.Count(stderr, "KEI_SECRETS_AZURE_VAULT_URL") != 1 {
		t.Fatalf("want exactly one warning naming the variable, got %q", stderr)
	}
	if strings.Contains(stderr, azureBareName) || strings.Contains(stderr, "billing-api-key") {
		t.Fatalf("warning leaks a ref: %q", stderr)
	}
}

func TestResolveExternalRefsAcceptsAGCPSchemelessRef(t *testing.T) {
	const gcpRef = "projects/acme-prod/secrets/crm-api-key"
	cfg := externalConfig(t, azureCatalog(t, gcpRef).server(t).URL)
	cfg.SecretsBackend = "gcp-secret-manager"
	store := &refStore{known: map[string]bool{gcpRef: true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil || len(out.Resolved) != 1 {
		t.Fatalf("out=%+v err=%v validated=%v", out, err, store.validated)
	}
}

// HAI-1023: the catalog qualifies external refs from the org/workspace
// credential store and sends secret_ref; the runtime prefers it and keeps the
// bare-name logic only for an older catalog that omits it.

func TestResolveExternalRef_UsesCatalogSecretRef(t *testing.T) {
	t.Setenv("KEI_SECRETS_AZURE_VAULT_URL", "")
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"": {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: azureBareName, SecretRef: azureQualified, SecretBackend: "azure-key-vault", Status: "pending"}}},
	}}
	cfg := externalConfig(t, catalog.server(t).URL)
	cfg.SecretsBackend = "azure-key-vault"
	var warnings bytes.Buffer
	cfg.Warnings = &warnings
	store := &refStore{known: map[string]bool{azureQualified: true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil || len(out.Resolved) != 1 || len(out.Unresolved) != 0 {
		t.Fatalf("out=%+v err=%v validated=%v", out, err, store.validated)
	}
	if warnings.Len() != 0 {
		t.Fatalf("no vault warning expected when the catalog qualifies the ref: %q", warnings.String())
	}
}

func TestResolveExternalRef_RejectsSecretRefForOtherBackend(t *testing.T) {
	for name, ref := range map[string]ExternalCredentialRef{
		"azure secret_ref":       {CredentialRef: azureBareName, SecretRef: azureQualified, SecretBackend: "azure-key-vault"},
		"azure ref, no backend":  {CredentialRef: azureBareName, SecretRef: azureQualified},
		"aws ref, other backend": {CredentialRef: "customer/crm/api-key", SecretRef: extRefA, SecretBackend: "azure-key-vault"},
	} {
		t.Run(name, func(t *testing.T) {
			ref.ConnectorID, ref.Field, ref.Status = extConnectorA, "api_key", "pending"
			catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{"": {Refs: []ExternalCredentialRef{ref}}}}
			cfg := externalConfig(t, catalog.server(t).URL) // aws-secrets-manager
			store := &refStore{known: map[string]bool{azureQualified: true, extRefA: true}}
			out, err := ResolveExternalRefs(context.Background(), cfg, store)
			if err != nil {
				t.Fatal(err)
			}
			if len(out.Resolved) != 0 || len(out.UnresolvedRefs) != 1 || out.UnresolvedRefs[0].Reason != ReasonNoBackend {
				t.Fatalf("out=%+v", out)
			}
			if len(store.validated) != 0 || store.gets != 0 {
				t.Fatalf("store called for another backend's ref: validated=%v gets=%d", store.validated, store.gets)
			}
		})
	}
}

func TestResolveExternalRef_FallsBackWhenSecretRefAbsent(t *testing.T) {
	catalog := &externalRefsCatalog{pages: map[string]externalCredentialRefsPage{
		"": {Refs: []ExternalCredentialRef{{ConnectorID: extConnectorA, Field: "api_key", CredentialRef: "customer/crm/api-key", Status: "pending"}}},
	}}
	cfg := externalConfig(t, catalog.server(t).URL)
	store := &refStore{known: map[string]bool{"aws-secrets-manager:///customer/crm/api-key": true}}
	out, err := ResolveExternalRefs(context.Background(), cfg, store)
	if err != nil || len(out.Resolved) != 1 {
		t.Fatalf("out=%+v err=%v validated=%v", out, err, store.validated)
	}
}

func TestResolveExternalRefsUsesConnectorLocations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/runtime/connector-credential-locations" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"connector_credential_locations": []map[string]string{{"connector_id": extConnectorA, "field": "api_key", "credential_source": "reference", "secret_backend": "aws-secrets-manager", "secret_ref": extRefA}, {"connector_id": extConnectorB, "field": "api_key", "credential_source": "delivered", "secret_backend": "aws-secrets-manager", "secret_ref": extRefB}}})
	}))
	defer srv.Close()
	store := &refStore{known: map[string]bool{extRefA: true, extRefB: true}}
	out, err := ResolveExternalRefs(context.Background(), externalConfig(t, srv.URL), store)
	if err != nil || !out.Listed || len(out.Resolved) != 1 || out.Resolved[0] != extConnectorA || len(store.validated) != 1 {
		t.Fatalf("output=%+v validated=%v err=%v", out, store.validated, err)
	}
}
