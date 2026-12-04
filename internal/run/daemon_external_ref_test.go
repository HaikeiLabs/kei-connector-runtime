package run

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
)

// External connector locations are resolved from the catalog and checked before use.

type runTestReference struct {
	ConnectorID, Field, SecretBackend, SecretRef string
	Generation                                   int
	External                                     bool
}

const (
	runExternalBareRef = "customer/crm/api-key"
	runExternalRef     = "aws-secrets-manager:///" + runExternalBareRef
)

// newRunExternalRig supplies a reference location for the connector field.
func newRunExternalRig(t *testing.T, descriptorRef string, entry runTestReference) *runDescriptorRig {
	t.Helper()
	rig := newRunDescriptorRig(t)
	source := "delivered"
	if entry.External {
		source = "reference"
	}
	rig.rows = []invoke.CredentialLocation{{ConnectorID: entry.ConnectorID, Field: entry.Field, CredentialSource: source, SecretBackend: entry.SecretBackend, SecretRef: entry.SecretRef, Generation: int64(entry.Generation)}}
	rig.store.values = map[string]string{runDescriptorBackend + "|" + runExternalRef: runDescriptorSentinel}
	rig.grant.Connector.CredentialRef = descriptorRef
	return rig
}

func runExternalEntry() runTestReference {
	return runTestReference{ConnectorID: runDescriptorConnector, Field: "api_key", SecretBackend: runDescriptorBackend, SecretRef: runExternalRef, External: true}
}

func (rig *runDescriptorRig) assertNoExternalLeak(out runOutcome) {
	rig.t.Helper()
	rig.assertNoLeak(out)
	for name, text := range map[string]string{"socket stream": out.raw + out.stdout + out.stderr, "audit": strings.Join(rig.audit, "\n")} {
		if strings.Contains(text, runExternalBareRef) {
			rig.t.Fatalf("%s leaked the external secret's location:\n%s", name, text)
		}
	}
}

func TestDaemonRunResolvesExternalRef(t *testing.T) {
	for name, descriptorRef := range map[string]string{
		"descriptor names the connector field": runDescriptorRef,
	} {
		t.Run(name, func(t *testing.T) {
			rig := newRunExternalRig(t, descriptorRef, runExternalEntry())
			out := rig.run()
			if out.done.Decision != "allow" || out.done.ExitCode != 0 {
				t.Fatalf("done = %+v\n%s", out.done, out.raw)
			}
			if !strings.Contains(out.stdout, fmt.Sprintf("len=%d", len(runDescriptorSentinel))) || !strings.Contains(out.stdout, "raw=[REDACTED]") {
				t.Fatalf("child did not receive the external credential: %q", out.stdout)
			}
			if rig.store.calls != 1 {
				t.Fatalf("store reads = %d, want 1", rig.store.calls)
			}
			rig.assertNoExternalLeak(out)
		})
	}
}

func TestDaemonRunExternalRefDenyMatrix(t *testing.T) {
	for name, tc := range map[string]struct {
		entry runTestReference
		want  string
	}{
		"missing field":    {runTestReference{ConnectorID: runDescriptorConnector, Field: "other_key", SecretBackend: runDescriptorBackend, SecretRef: runExternalRef, External: true}, "credential_unavailable"},
		"backend mismatch": {runTestReference{ConnectorID: runDescriptorConnector, Field: "api_key", SecretBackend: "azure-key-vault", SecretRef: "https://acme.vault.azure.net/secrets/crm-dsn", External: true}, "credential_backend_mismatch"},
	} {
		t.Run(name, func(t *testing.T) {
			rig := newRunExternalRig(t, runDescriptorRef, tc.entry)
			out := rig.run()
			if out.done.Decision != "deny" || out.done.ReasonCode != tc.want {
				t.Fatalf("decision %s reason %s, want %s", out.done.Decision, out.done.ReasonCode, tc.want)
			}
			if _, err := os.Stat(rig.marker); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("child ran on denial")
			}
			rig.assertNoExternalLeak(out)
		})
	}
}
