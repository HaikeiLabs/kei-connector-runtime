package connectorruntime

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/secrets"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/google/uuid"
)

// runModelProfile resolves the runtime's assigned model profile and prints it
// with its secret_ref (ADR-051): the harness reads the key from that
// reference with its own identity. Until the compatibility window ends it
// also prints the key as api_key, read from the configured secret store,
// unless --metadata-only or KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false. The
// key goes only to stdout and is never logged.
func runModelProfile(args []string) int {
	fs := flag.NewFlagSet("model profile", flag.ContinueOnError)
	agentID := fs.String("agent-id", "", "agent UUID whose assigned model profile to resolve")
	profileID := fs.String("profile-id", "", "model profile ID (must be assigned to the selected agent)")
	metadataOnly := fs.Bool("metadata-only", false, "print the profile and its secret_ref without reading or printing the API key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := configFromEnv()
	if !cfg.IsRuntime() || cfg.RuntimeToken == "" || cfg.RuntimeControlPlaneURL == "" {
		fmt.Fprintln(os.Stderr, "model profile requires KEI_RUNTIME_TOKEN and KEI_RUNTIME_CONTROL_PLANE_URL")
		return 2
	}
	var requestedAgentID string
	if *agentID != "" {
		parsedAgentID, err := uuid.Parse(*agentID)
		if err != nil || parsedAgentID == uuid.Nil {
			fmt.Fprintln(os.Stderr, "model profile --agent-id must be a valid UUID")
			return 2
		}
		requestedAgentID = parsedAgentID.String()
	}
	client := NewControlPlaneModelProfileClient(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var profile *ModelProfile
	var err error
	if *profileID != "" {
		parsedProfileID, parseErr := uuid.Parse(*profileID)
		if parseErr != nil || parsedProfileID == uuid.Nil {
			fmt.Fprintln(os.Stderr, "model profile --profile-id must be a valid UUID")
			return 2
		}
		fmt.Fprintln(os.Stderr, "model profile lookup: selected assigned profile")
		profile, err = client.GetRuntimeModelProfileForAgent(ctx, parsedProfileID.String(), requestedAgentID)
		if err == nil && profile == nil {
			err = fmt.Errorf("profile %q is not assigned to the selected agent", parsedProfileID)
		}
	} else if requestedAgentID == "" {
		fmt.Fprintln(os.Stderr, "model profile lookup: runtime default agent assignment")
		profile, err = client.GetRuntimeAssignedModelProfile(ctx)
	} else {
		fmt.Fprintln(os.Stderr, "model profile lookup: requested agent assignment")
		profile, err = client.GetRuntimeAssignedModelProfileForAgent(ctx, requestedAgentID)
	}
	if err == nil && profile == nil {
		if requestedAgentID == "" {
			err = fmt.Errorf("runtime has no active model profile assigned to its default agent (or has no default agent assigned)")
		} else {
			err = fmt.Errorf("runtime has no active model profile assigned to the selected agent")
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "model profile resolution failed: %v\n", err)
		return 1
	}
	if profile == nil {
		fmt.Fprintln(os.Stderr, "model profile not found")
		return 2
	}
	if profile.Status != "active" {
		fmt.Fprintln(os.Stderr, "model profile is not active")
		return 2
	}
	if *metadataOnly || profile.AuthType != "api_key" || cfg.OmitModelCredentialInListings {
		// ADR-051: the profile and its secret_ref, never the key. A harness
		// reads the key from secret_ref with its own identity.
		metadata := *profile
		metadata.CredentialStoreInstallation = ""
		if err := json.NewEncoder(os.Stdout).Encode(metadata); err != nil {
			fmt.Fprintf(os.Stderr, "write model profile metadata: %v\n", err)
			return 1
		}
		return 0
	}
	// Compatibility window (ADR-051): still print the key, marked
	// deprecated, with a warning and an audit record.
	value, getErr := modelProfileSecretGet(ctx, profile.SecretBackend, profile.SecretRef)
	if getErr != nil || value == nil {
		fmt.Fprintf(os.Stderr, "model profile credential unavailable: %v\n", getErr)
		return 1
	}
	response := struct {
		*ModelProfile
		APIKey       string   `json:"api_key"`
		Deprecations []string `json:"deprecations"`
	}{ModelProfile: profile, APIKey: *value, Deprecations: []string{keiruntime.ModelCredentialListingDeprecation}}
	fmt.Fprintln(os.Stderr, "warning: api_key in `kei-proxy model profile` is deprecated (ADR-051) and is removed in the next minor release; read the key from secret_ref with the harness's own identity, then set KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false")
	auditModelProfileCredentialRead(cfg, profile)
	if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
		fmt.Fprintf(os.Stderr, "write model profile response: %v\n", err)
		return 1
	}
	return 0
}

// auditModelProfileCredentialRead appends the decision audit record for a
// deprecated key read to the runtime's audit spool (KEI_PROXY_AUDIT, else the
// spool under KEI_RUNTIME_STATE_DIR), which the collector ships. With neither
// set, or when the append fails, the read is not audited and a warning says so.
func auditModelProfileCredentialRead(cfg Config, profile *ModelProfile) {
	path := keiruntime.ResolveAuditPath(cfg.AuditPath, cfg.RuntimeStateDir)
	if path == "" {
		fmt.Fprintln(os.Stderr, "warning: no audit spool (KEI_PROXY_AUDIT or KEI_RUNTIME_STATE_DIR); this key read is not audited")
		return
	}
	record := keiruntime.ModelCredentialListingAuditEvent(keiruntime.ModelCredentialListingRead{
		Surface: keiruntime.ModelCredentialSurfaceCLI, ProfileID: profile.ProfileID, AgentID: profile.AgentID, OrgID: profile.OrgID,
	})
	if err := keiruntime.NewAuditSpool(path, cfg.AuditMaxBytes).Append(keiruntime.EventClassDecision, record); err != nil {
		fmt.Fprintf(os.Stderr, "warning: audit spool append failed; this key read is not audited: %v\n", err)
	}
}

func runModelProfiles(args []string) int {
	fs := flag.NewFlagSet("model profiles", flag.ContinueOnError)
	agentID := fs.String("agent-id", "", "agent UUID whose assigned model profiles to list")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := configFromEnv()
	if !cfg.IsRuntime() || cfg.RuntimeToken == "" || cfg.RuntimeControlPlaneURL == "" {
		fmt.Fprintln(os.Stderr, "model profiles requires KEI_RUNTIME_TOKEN and KEI_RUNTIME_CONTROL_PLANE_URL")
		return 2
	}
	requestedAgentID := ""
	if *agentID != "" {
		parsedAgentID, err := uuid.Parse(*agentID)
		if err != nil || parsedAgentID == uuid.Nil {
			fmt.Fprintln(os.Stderr, "model profiles --agent-id must be a valid UUID")
			return 2
		}
		requestedAgentID = parsedAgentID.String()
	}
	client := NewControlPlaneModelProfileClient(cfg.RuntimeControlPlaneURL, cfg.RuntimeToken, 10*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	profiles, err := client.ListRuntimeModelProfiles(ctx, requestedAgentID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "model profile list failed: %v\n", err)
		return 1
	}
	if err := json.NewEncoder(os.Stdout).Encode(profiles); err != nil {
		fmt.Fprintf(os.Stderr, "write model profile list: %v\n", err)
		return 1
	}
	return 0
}

// modelProfileSecretGet reads a model profile's API key from the configured
// secret store. A variable so tests can stand in for the store.
var modelProfileSecretGet = func(ctx context.Context, backend, ref string) (*string, error) {
	store, err := secrets.NewStoreFromEnv()
	if err != nil {
		return nil, err
	}
	return store.Get(ctx, backend, ref)
}
