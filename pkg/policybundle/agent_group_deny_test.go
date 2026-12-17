package policybundle

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/HaikeiLabs/kei-connector-contracts/bundle"
)

// The runtime's own v2 evaluator (harness tools, connector plans, unregistered
// tools and Pi paths) must apply the same rule as the contracts evaluator: a
// deny whose source is group:<name> also matches when the calling agent is in
// that group, and an agent's groups never satisfy a permit.

func agentGroupSubject() *SessionSubject {
	return &SessionSubject{UserID: "user-alice", Source: "discord", ExternalID: "ext-alice", Status: SubjectLinked}
}

func quarantine(agentID string) []bundle.AgentGroupMembership {
	return []bundle.AgentGroupMembership{{AgentID: agentID, Groups: []string{"quarantine"}}}
}

func agentGroupToolPolicy(id, effect, principal string) any {
	return map[string]any{
		"policy_id": id, "name": id, "effect": effect, "priority": 10,
		"scope":    map[string]any{"org_id": "org-v2", "workspace_id": "ws-v2"},
		"selector": map[string]any{"source_principal": principal, "source": "discord", "tool": "github.create_fix_pr"},
	}
}

func TestV2HarnessToolDeniesWhenAgentIsInDeniedGroup(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	policies := []any{
		agentGroupToolPolicy("permit-alice", "permit", "user:user-alice"),
		agentGroupToolPolicy("deny-quarantine", "deny", "group:quarantine"),
	}

	t.Run("agent in the denied group", func(t *testing.T) {
		v := v2HarnessBundleWithPolicies(t, now, policies)
		v.Payload.AgentGroupMemberships = quarantine("agent-a")
		d := v.EvaluateV2HarnessTool("github.create_fix_pr", "agent-a", agentGroupSubject(), now)
		if d.Outcome != "deny" || d.ReasonCode != "policy_deny" || d.PolicyID != "deny-quarantine" {
			t.Fatalf("decision = %+v, want policy_deny by deny-quarantine", d)
		}
		release := v.EvaluateV2HarnessToolRelease("github.create_fix_pr", "agent-a", "conn-a", "", "", agentGroupSubject(), now)
		if release.Outcome != "deny" || release.PolicyID != "deny-quarantine" {
			t.Fatalf("release decision = %+v, want deny by deny-quarantine", release)
		}
	})

	t.Run("another agent is unaffected", func(t *testing.T) {
		v := v2HarnessBundleWithPolicies(t, now, policies)
		v.Payload.AgentGroupMemberships = quarantine("agent-a")
		d := v.EvaluateV2HarnessTool("github.create_fix_pr", "agent-b", agentGroupSubject(), now)
		if d.Outcome != "allow" || d.PolicyID != "permit-alice" {
			t.Fatalf("decision = %+v, want allow by permit-alice", d)
		}
	})

	t.Run("bundle without the field behaves as before", func(t *testing.T) {
		v := v2HarnessBundleWithPolicies(t, now, policies)
		if v.Payload.AgentGroupMemberships != nil {
			t.Fatalf("fixture unexpectedly carries agent group memberships")
		}
		d := v.EvaluateV2HarnessTool("github.create_fix_pr", "agent-a", agentGroupSubject(), now)
		if d.Outcome != "allow" || d.PolicyID != "permit-alice" {
			t.Fatalf("decision = %+v, want allow by permit-alice", d)
		}
	})

	t.Run("agent groups never satisfy a permit", func(t *testing.T) {
		v := v2HarnessBundleWithPolicies(t, now, []any{agentGroupToolPolicy("permit-quarantine", "permit", "group:quarantine")})
		v.Payload.AgentGroupMemberships = quarantine("agent-a")
		d := v.EvaluateV2HarnessTool("github.create_fix_pr", "agent-a", agentGroupSubject(), now)
		if d.Outcome != "deny" || d.ReasonCode != "no_matching_policy" {
			t.Fatalf("decision = %+v, want no_matching_policy", d)
		}
	})

	t.Run("only the group form matches an agent group", func(t *testing.T) {
		v := v2HarnessBundleWithPolicies(t, now, []any{
			agentGroupToolPolicy("permit-alice", "permit", "user:user-alice"),
			agentGroupToolPolicy("deny-role", "deny", "role:quarantine"),
			agentGroupToolPolicy("deny-user", "deny", "user:quarantine"),
		})
		v.Payload.AgentGroupMemberships = quarantine("agent-a")
		d := v.EvaluateV2HarnessTool("github.create_fix_pr", "agent-a", agentGroupSubject(), now)
		if d.Outcome != "allow" || d.PolicyID != "permit-alice" {
			t.Fatalf("decision = %+v, want allow by permit-alice", d)
		}
	})
}

func TestV2PlanDeniesWhenAgentIsInDeniedGroup(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	subject := &SessionSubject{UserID: "user-alice", Source: "discord", ExternalID: "ext-alice", Status: SubjectLinked}
	deny := map[string]any{
		"policy_id": "deny-quarantine-checks", "name": "deny-quarantine-checks", "effect": "deny", "priority": 10,
		"scope":    map[string]any{"org_id": "org-v2", "workspace_id": "ws-v2", "agent_id": "agent-a"},
		"selector": map[string]any{"source_principal": "group:quarantine", "source": "github", "connector_id": "conn-a", "tool": "github.review_pr", "capability": "check.read"},
	}
	checks := []any{v2Permit("permit-pr", "pull_request.read"), v2Permit("permit-checks", "check.read"), deny}

	t.Run("agent in the denied group", func(t *testing.T) {
		v := v2ToolBundle(t, now, checks)
		v.Payload.AgentGroupMemberships = quarantine("agent-a")
		d := v.EvaluateV2Plan("github.review_pr", "agent-a", subject, v2TestPlanOps(), now)
		if d.Outcome != "deny" || d.ReasonCode != "policy_deny" || d.PolicyID != "deny-quarantine-checks" {
			t.Fatalf("decision = %+v, want policy_deny by deny-quarantine-checks", d)
		}
	})

	t.Run("bundle without the field behaves as before", func(t *testing.T) {
		v := v2ToolBundle(t, now, checks)
		d := v.EvaluateV2Plan("github.review_pr", "agent-a", subject, v2TestPlanOps(), now)
		if d.Outcome != "allow" {
			t.Fatalf("decision = %+v, want allow", d)
		}
	})
}

func TestV2UnregisteredToolDeniesWhenAgentIsInDeniedGroup(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	build := func(t *testing.T, memberships []bundle.AgentGroupMembership) *Verified {
		t.Helper()
		doc := v2BundleDoc(now)
		doc["subject"] = map[string]any{"user_id": "user-owner", "email": "owner@example.com", "groups": []string{}}
		set := doc["policy_set"].(map[string]any)
		scope := map[string]any{"org_id": v2Org, "workspace_id": v2Workspace}
		set["tool_policies"] = []any{
			map[string]any{"policy_id": "permit-owner", "name": "permit-owner", "effect": "permit", "priority": 10, "scope": scope, "selector": map[string]any{"source_principal": "user:user-owner", "tool": "Bash"}},
			map[string]any{"policy_id": "deny-quarantine", "name": "deny-quarantine", "effect": "deny", "priority": 10, "scope": scope, "selector": map[string]any{"source_principal": "group:quarantine", "tool": "Bash"}},
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var payload Payload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		payload.AgentGroupMemberships = memberships
		return &Verified{Payload: payload, PayloadBytes: raw, Digest: "sha256:unregistered-agent-group"}
	}
	owner := &SessionSubject{UserID: "user-owner", Source: "installation_owner", Status: SubjectLinked}

	if d := build(t, quarantine("agent-a")).EvaluateV2UnregisteredTool("Bash", "agent-a", owner, now); d.Outcome != "deny" || d.PolicyID != "deny-quarantine" {
		t.Fatalf("with agent groups: decision = %+v, want deny by deny-quarantine", d)
	}
	if d := build(t, nil).EvaluateV2UnregisteredTool("Bash", "agent-a", owner, now); d.Outcome != "allow" || d.PolicyID != "permit-owner" {
		t.Fatalf("without agent groups: decision = %+v, want allow by permit-owner", d)
	}
}

func TestV2HarnessPathDeniesWhenAgentIsInDeniedGroup(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	build := func(t *testing.T, memberships []bundle.AgentGroupMembership) *Verified {
		t.Helper()
		doc := v2BundleDoc(now)
		set := doc["policy_set"].(map[string]any)
		scope := map[string]any{"org_id": v2Org, "workspace_id": v2Workspace}
		set["harness_policies"] = []any{
			map[string]any{"policy_id": "permit-tmp", "name": "permit-tmp", "src_pattern": "user:user-alice", "dst_pattern": "path:/tmp/**", "action": "permit", "priority": 10, "scope": scope},
			map[string]any{"policy_id": "deny-quarantine-tmp", "name": "deny-quarantine-tmp", "src_pattern": "group:quarantine", "dst_pattern": "path:/tmp/**", "action": "deny", "priority": 10, "scope": scope},
		}
		raw, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		var payload Payload
		if err := json.Unmarshal(raw, &payload); err != nil {
			t.Fatal(err)
		}
		payload.AgentGroupMemberships = memberships
		return &Verified{Payload: payload, PayloadBytes: raw, Digest: "sha256:path-agent-group"}
	}

	if d := build(t, quarantine("agent-a")).EvaluateV2HarnessPath("/tmp/fixture", "agent-a", agentGroupSubject(), now); d.Outcome != "deny" || d.PolicyID != "deny-quarantine-tmp" {
		t.Fatalf("with agent groups: decision = %+v, want deny by deny-quarantine-tmp", d)
	}
	if d := build(t, nil).EvaluateV2HarnessPath("/tmp/fixture", "agent-a", agentGroupSubject(), now); d.Outcome != "allow" || d.PolicyID != "permit-tmp" {
		t.Fatalf("without agent groups: decision = %+v, want allow by permit-tmp", d)
	}
}

// Shell and MCP delegate to the contracts evaluator; this pins that the
// runtime hands it the bundle's agent group memberships.
func TestV2ShellAndMCPDenyWhenAgentIsInDeniedGroup(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	v := v2MCPBundle(t, now, []mcpTestPolicy{
		{id: "permit-alice-mcp", src: "user:user-alice", dst: "mcp:slack", action: "permit", priority: 10},
		{id: "deny-quarantine-mcp", src: "group:quarantine", dst: "mcp:slack", action: "deny", priority: 10},
		{id: "permit-alice-shell", src: "user:user-alice", dst: "shell:git status", action: "permit", priority: 10},
		{id: "deny-quarantine-shell", src: "group:quarantine", dst: "shell:git status", action: "deny", priority: 10},
	})
	if d := v.EvaluateV2MCP("slack", "list_channels", "agent-a", "claude_code", agentGroupSubject(), now); d.Outcome != "allow" {
		t.Fatalf("mcp without agent groups: decision = %+v, want allow", d)
	}
	if d := v.EvaluateV2Shell([]string{"git", "status"}, "agent-a", agentGroupSubject(), now); d.Outcome != "allow" {
		t.Fatalf("shell without agent groups: decision = %+v, want allow", d)
	}
	v.Payload.AgentGroupMemberships = quarantine("agent-a")
	if d := v.EvaluateV2MCP("slack", "list_channels", "agent-a", "claude_code", agentGroupSubject(), now); d.Outcome != "deny" || d.PolicyID != "deny-quarantine-mcp" {
		t.Fatalf("mcp with agent groups: decision = %+v, want deny by deny-quarantine-mcp", d)
	}
	if d := v.EvaluateV2Shell([]string{"git", "status"}, "agent-a", agentGroupSubject(), now); d.Outcome != "deny" || d.PolicyID != "deny-quarantine-shell" {
		t.Fatalf("shell with agent groups: decision = %+v, want deny by deny-quarantine-shell", d)
	}
}
