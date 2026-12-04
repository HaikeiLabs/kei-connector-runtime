package invoke

// Secret resolution for opaque_ref connector descriptors inside the serve
// daemon (ADR-034, HAI-378 amendment). The descriptor names only a
// kei://connectors/<id>/<field> reference and a backend kind; the
// backend-qualified location comes from an in-memory catalog snapshot, and the value from the tenant secret
// store, read with the runtime's own cloud identity. The value is returned to
// the caller that applies it to the provider request and is never logged,
// encoded, or part of an error.

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-contracts/contract"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/credentials"
	runtimecredentials "github.com/HaikeiLabs/kei-connector-runtime/internal/credentials"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// Descriptor is the catalog's non-secret connector metadata on an allow, plus
// the secret backend an opaque_ref resolves in.
type Descriptor struct {
	contract.Metadata
	CredentialBackend string `json:"credential_backend,omitempty"`
	// CredentialSecretRef is where the control plane's connector secret
	// delivery wrote the credential (HAI-262), when it did.
	CredentialSecretRef string `json:"credential_secret_ref,omitempty"`
}

// Secrets resolves opaque_ref descriptor credentials for the serve daemon.
// SecretResolver reads the tenant secret store on each call; SecretCache
// (HAI-1071) serves shared connectors from memory.
type Secrets interface {
	Resolve(ctx context.Context, c policybundle.Connector) (string, error)
	CheckExternalField(c policybundle.Connector, field string) error
}

// SecretResolver resolves an opaque_ref bundle descriptor's credential inside
// the serve daemon.
type CredentialLocation struct {
	ConnectorID      string `json:"connector_id"`
	Field            string `json:"field"`
	CredentialSource string `json:"credential_source"`
	SecretBackend    string `json:"secret_backend"`
	SecretRef        string `json:"secret_ref"`
	Generation       int64  `json:"generation,omitempty"`
}

func (CredentialLocation) String() string   { return "[REDACTED]" }
func (CredentialLocation) GoString() string { return "[REDACTED]" }

type LocationSource interface {
	List(context.Context, string) ([]CredentialLocation, string, bool, error)
}
type locationSnapshot struct {
	mu   sync.RWMutex
	rows []CredentialLocation
	etag string
}

func (*locationSnapshot) String() string   { return "[REDACTED]" }
func (*locationSnapshot) GoString() string { return "[REDACTED]" }

type SecretResolver struct {
	Locations LocationSource
	snapshot  *locationSnapshot
	Store     credentials.Store
	// Timeout bounds one secret-store read; zero means credentials.DefaultTimeout.
	Timeout time.Duration
}

// SecretError is a fail-closed descriptor credential outcome with a reason
// code from the ADR-034 failure table. It never carries a reference or value.
type SecretError struct {
	Code   string
	Reason string
}

func (e *SecretError) Error() string { return e.Code + ": " + e.Reason }

const connectorRefPrefix = "kei://connectors/"

// ParseConnectorRef splits a kei://connectors/<connector id>/<field> reference.
func ParseConnectorRef(ref string) (connectorID, field string, ok bool) {
	rest, found := strings.CutPrefix(ref, connectorRefPrefix)
	if !found {
		return "", "", false
	}
	connectorID, field, found = strings.Cut(rest, "/")
	if !found || connectorID == "" || field == "" || strings.Contains(field, "/") {
		return "", "", false
	}
	return connectorID, field, true
}

// IsExternalRef reports whether a descriptor credential_ref is the
// customer's own secret (an external credential_ref, HAI-1000) rather than a
// kei://connectors reference.
func IsExternalRef(ref string) bool {
	return ref != "" && !strings.HasPrefix(ref, connectorRefPrefix)
}

// CheckExternalField validates the descriptor against the in-memory location snapshot.
func (r SecretResolver) CheckExternalField(c policybundle.Connector, field string) error {
	id, descriptorField, ok := ParseConnectorRef(c.CredentialRef)
	if !ok || id != c.ID || descriptorField != field || c.CredentialBackend == "" {
		return &SecretError{"unresolved_reference", "invalid connector credential reference"}
	}
	_, err := r.location(c, field)
	return err
}

// Resolve returns the credential value for descriptor c, or a *SecretError.
// Nothing is retried, and no other backend is tried.
func (r SecretResolver) Resolve(ctx context.Context, c policybundle.Connector) (string, error) {
	if contract.CredentialSource(c.CredentialSource) != contract.CredentialSourceOpaqueRef || c.CredentialBackend == "" {
		return "", &SecretError{"descriptor_invalid", "invalid connector descriptor"}
	}
	id, field, ok := ParseConnectorRef(c.CredentialRef)
	if !ok || id != c.ID {
		return "", &SecretError{"descriptor_invalid", "invalid connector descriptor"}
	}
	entry, err := r.location(c, field)
	if err != nil {
		return "", err
	}
	if r.Store == nil {
		return "", &SecretError{"credential_unavailable", "the connector credential is not available"}
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = credentials.DefaultTimeout
	}
	lookupCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	value, err := r.Store.Get(lookupCtx, entry.SecretBackend, entry.SecretRef)
	if err != nil || value == nil || *value == "" {
		return "", &SecretError{"credential_unavailable", "the connector credential is not available"}
	}
	return *value, nil
}

func (r SecretResolver) location(c policybundle.Connector, field string) (CredentialLocation, error) {
	unavailable := &SecretError{"credential_unavailable", "the connector credential is not available"}
	mismatch := &SecretError{"credential_backend_mismatch", "the connector credential does not match the descriptor"}

	if r.snapshot == nil {
		return CredentialLocation{}, unavailable
	}
	r.snapshot.mu.RLock()
	defer r.snapshot.mu.RUnlock()
	for _, row := range r.snapshot.rows {
		if row.ConnectorID != c.ID || row.Field != field {
			continue
		}
		if row.SecretBackend != c.CredentialBackend {
			return CredentialLocation{}, mismatch
		}
		switch row.CredentialSource {
		case "delivered":
			if !ConnectorSecretRefNamesField(row.SecretRef, c.ID, field) {
				return CredentialLocation{}, mismatch
			}
		case "reference":
		default:
			return CredentialLocation{}, unavailable
		}
		return row, nil
	}

	return CredentialLocation{}, unavailable
}

// ConnectorSecretRefNamesField checks that a delivered location belongs to the field.
func ConnectorSecretRefNamesField(ref, id, field string) bool {
	return runtimecredentials.ConnectorSecretRefNamesField(ref, id, field)
}
