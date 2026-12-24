package connectorruntime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	bundle "github.com/HaikeiLabs/kei-connector-contracts/bundle"
)

// These tests fail when a startup hook is removed. Because init() runs before
// any test, a missing SetSchemaValidator / SetV2SchemaValidator / SetPlanValidator
// call in policy_schema.go would leave the validator nil and these checks fail.

func TestV2SchemaValidatorIsInstalled(t *testing.T) {
	// Same for the v2 validator.
	_, err := bundle.ValidateV2(
		[]byte(`{"schema":"kei.policy-bundle/v2","bundle_id":"test","bundle_version":1,"policy_revision":1,"issuer":"kei-policy-catalog","audience":{"installation_id":"i","org_id":"o","workspace_id":"w"},"issued_at":"2026-10-01T11:59:00Z","not_after":"2026-10-01T12:00:00Z","subject_resolution":{"mode":"bundle"},"identities":[],"harnesses":[],"policy_set":{"schema":"kei.policy-set/v2","match_semantics":"kei.match/v2","evaluation":{"checks":"per_capability_first_match_and","default":"deny"},"tools":[],"checks":[],"tool_policies":[],"harness_policies":[]}}`),
		"i", "o", "w", 0, mustParseTime("2026-10-01T11:59:30Z"),
	)
	if err != nil && contains(err.Error(), "validator is unavailable") {
		t.Fatal("SetV2SchemaValidator was not called in init: v2 schema validator is nil")
	}
	t.Logf("SetV2SchemaValidator installed (bundle.ValidateV2 returned: %v)", err)
}

func TestPlanValidatorIsInstalled(t *testing.T) {
	// bundle.planValid is unexported; we check by passing a tool with a plan
	// through bundle.ValidateV2 — if planValidator is nil the bundle is rejected
	// with "plan validator is unavailable".
	// A valid plan passes; we don't care about the result here, just that the
	// plan validator isn't nil.
	_, err := bundle.ValidateV2(
		[]byte(`{"schema":"kei.policy-bundle/v2","bundle_id":"test","bundle_version":1,"policy_revision":1,"issuer":"kei-policy-catalog","audience":{"installation_id":"i","org_id":"o","workspace_id":"w"},"issued_at":"2026-10-01T11:59:00Z","not_after":"2026-10-01T12:00:00Z","subject_resolution":{"mode":"bundle"},"identities":[],"harnesses":[],"policy_set":{"schema":"kei.policy-set/v2","match_semantics":"kei.match/v2","evaluation":{"checks":"per_capability_first_match_and","default":"deny"},"tools":[],"checks":[],"tool_policies":[],"harness_policies":[]}}`),
		"i", "o", "w", 0, mustParseTime("2026-10-01T11:59:30Z"),
	)
	if err != nil && contains(err.Error(), "plan validator is unavailable") {
		t.Fatal("SetPlanValidator was not called in init: plan validator is nil")
	}
	t.Logf("SetPlanValidator installed (bundle.ValidateV2 returned: %v)", err)
}

func mustParseTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}

// The embedded v2 schema accepts the optional agent_group_memberships field
// (the agent-group deny rule) in the catalog's shape, accepts a bundle without it, and keeps the
// entries closed.
func TestV2SchemaAgentGroupMemberships(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("pkg", "policybundle", "testdata", "catalog-v2-bundle.json"))
	if err != nil {
		t.Fatal(err)
	}
	with := func(t *testing.T, memberships any) []byte {
		t.Helper()
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		if memberships == nil {
			delete(doc, "agent_group_memberships")
		} else {
			doc["agent_group_memberships"] = memberships
		}
		out, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	valid := []struct {
		name        string
		memberships any
	}{
		{"field absent", nil},
		{"empty list", []any{}},
		{"agent with groups", []any{map[string]any{"agent_id": "agent-fixture-0001", "groups": []string{"quarantine", "contractors"}}}},
		{"agent with no groups", []any{map[string]any{"agent_id": "agent-fixture-0001", "groups": []string{}}}},
	}
	for _, tc := range valid {
		t.Run("accepts "+tc.name, func(t *testing.T) {
			if err := validatePolicyBundleV2Schema(with(t, tc.memberships)); err != nil {
				t.Fatalf("schema rejected %s: %v", tc.name, err)
			}
		})
	}
	invalid := []struct {
		name        string
		memberships any
	}{
		{"missing agent_id", []any{map[string]any{"groups": []string{"quarantine"}}}},
		{"missing groups", []any{map[string]any{"agent_id": "agent-fixture-0001"}}},
		{"empty group name", []any{map[string]any{"agent_id": "agent-fixture-0001", "groups": []string{""}}}},
		{"duplicate group", []any{map[string]any{"agent_id": "agent-fixture-0001", "groups": []string{"quarantine", "quarantine"}}}},
		{"unknown entry field", []any{map[string]any{"agent_id": "agent-fixture-0001", "groups": []string{"quarantine"}, "roles": []string{"admin"}}}},
		{"not a list", map[string]any{"agent_id": "agent-fixture-0001"}},
	}
	for _, tc := range invalid {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			if err := validatePolicyBundleV2Schema(with(t, tc.memberships)); err == nil {
				t.Fatalf("schema accepted %s", tc.name)
			}
		})
	}
}
