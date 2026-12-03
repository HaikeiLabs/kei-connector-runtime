package invoke

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

const (
	externalConnectorID = "00000000-0000-4000-8000-000000001000"
	externalBackend     = "aws-secrets-manager"
	externalRef         = "aws-secrets-manager://us-east-1/customer/crm/api-key"
	externalValue       = "external-sentinel-value"
)

type externalSecretStore struct {
	values map[string]string
	reads  []string
}

func (s *externalSecretStore) Get(_ context.Context, backend, ref string) (*string, error) {
	s.reads = append(s.reads, backend+"|"+ref)
	value, ok := s.values[backend+"|"+ref]
	if !ok {
		return nil, errors.New("secret not found")
	}
	return &value, nil
}
func externalDescriptor() policybundle.Connector {
	return policybundle.Connector{ID: externalConnectorID, CredentialSource: "opaque_ref", AccountModel: "shared", CredentialRef: "kei://connectors/" + externalConnectorID + "/api_key", CredentialBackend: externalBackend}
}
func TestSecretResolverExternalLocation(t *testing.T) {
	row := CredentialLocation{ConnectorID: externalConnectorID, Field: "api_key", CredentialSource: "reference", SecretBackend: externalBackend, SecretRef: externalRef}
	for name, tc := range map[string]struct {
		row  CredentialLocation
		want string
	}{
		"reference":                              {row: row},
		"missing field":                          {row: CredentialLocation{ConnectorID: externalConnectorID, Field: "other", CredentialSource: "reference", SecretBackend: externalBackend, SecretRef: externalRef}, want: "credential_unavailable"},
		"backend mismatch":                       {row: CredentialLocation{ConnectorID: externalConnectorID, Field: "api_key", CredentialSource: "reference", SecretBackend: "azure-key-vault", SecretRef: externalRef}, want: "credential_backend_mismatch"},
		"delivered location names another field": {row: CredentialLocation{ConnectorID: externalConnectorID, Field: "api_key", CredentialSource: "delivered", SecretBackend: externalBackend, SecretRef: externalRef}, want: "credential_backend_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			store := &externalSecretStore{values: map[string]string{externalBackend + "|" + externalRef: externalValue}}
			resolver := SecretResolver{snapshot: &locationSnapshot{rows: []CredentialLocation{tc.row}}, Store: store}
			value, err := resolver.Resolve(context.Background(), externalDescriptor())
			if tc.want == "" {
				if err != nil || value != externalValue {
					t.Fatalf("resolve failed: %v", err)
				}
				if err := resolver.CheckExternalField(externalDescriptor(), "api_key"); err != nil {
					t.Fatalf("field check failed: %v", err)
				}
				return
			}
			if codeOf(err) != tc.want || len(store.reads) != 0 {
				t.Fatalf("error %v, reads %d, want %s", err, len(store.reads), tc.want)
			}
			if strings.Contains(err.Error(), externalRef) || strings.Contains(err.Error(), externalValue) {
				t.Fatal("error exposed a location or value")
			}
		})
	}
}
