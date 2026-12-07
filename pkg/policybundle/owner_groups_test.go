package policybundle

import (
	"encoding/json"
	"testing"
	"time"
)

const ownerGroupTool = "github.review_pr"

type ownerRule struct {
	id, effect, principal, connector string
}

// ownerGroupBundle is a v2 harness bundle whose installation subject is
// user-alice in subjectGroups, with the given identities and tool policies.
func ownerGroupBundle(t *testing.T, now time.Time, subjectGroups []string, identities []Identity, rules ...ownerRule) *Verified {
	t.Helper()
	v := v2HarnessBundle(t, now, "linked", "permit")
	var set map[string]any
	if err := json.Unmarshal(v.Payload.PolicySet, &set); err != nil {
		t.Fatal(err)
	}
	policies := []any{}
	for _, r := range rules {
		selector := map[string]any{"source_principal": r.principal, "tool": ownerGroupTool}
		if r.connector != "" {
			selector["connector_id"] = r.connector
		}
		policies = append(policies, map[string]any{
			"policy_id": r.id, "name": r.id, "effect": r.effect, "priority": 10,
			"scope": map[string]any{"org_id": "org-v2", "workspace_id": "ws-v2"}, "selector": selector,
		})
	}
	set["tool_policies"] = policies
	raw, err := json.Marshal(set)
	if err != nil {
		t.Fatal(err)
	}
	v.Payload.PolicySet = raw
	// The catalog sends an empty array, not a missing one, when nobody is linked.
	v.Payload.Identities = append([]Identity{}, identities...)
	v.Payload.Subject = &InstallationSubject{UserID: "user-alice", Groups: subjectGroups}
	return v
}

// The installation owner's groups are the verified bundle's subject.groups: a
// bundle for an owner with no linked chat identity carries no identities.
func TestEvaluateV2HarnessToolUsesTheOwnersSubjectGroups(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	owner := &SessionSubject{UserID: "user-alice", Source: "installation_owner", ExternalID: "user-alice", Status: SubjectLinked}
	discord := &SessionSubject{UserID: "user-alice", Source: "discord", ExternalID: "ext-alice", Status: SubjectLinked}
	mail := []string{"mail"}
	linked := func(groups ...string) []Identity {
		return []Identity{{Source: "discord", ExternalID: "ext-alice", UserID: "user-alice", Status: SubjectLinked, Groups: groups}}
	}
	named := ownerRule{"named", "permit", "group:mail", "conn-a"}
	toolOnly := ownerRule{"tool-only", "permit", "group:mail", ""}

	for _, tc := range []struct {
		name          string
		subject       *SessionSubject
		subjectGroups []string
		identities    []Identity
		rules         []ownerRule
		connector     string
		call, release string // "allow", or the deny reason code
	}{
		{"a permit naming the connector", owner, mail, nil, []ownerRule{named}, "conn-a", "allow", "allow"},
		{"a tool-only permit releases nothing", owner, mail, nil, []ownerRule{toolOnly}, "conn-a", "allow", ReasonConnectorNotNamed},
		{"a permit naming another connector", owner, mail, nil, []ownerRule{named}, "conn-b", "no_matching_policy", "no_matching_policy"},
		{"a connector permit does not cover a call without one", owner, mail, nil, []ownerRule{named}, "", "no_matching_policy", "no_matching_policy"},
		{"a group deny naming the connector", owner, mail, nil, []ownerRule{{"any", "permit", "user:user-alice", "conn-a"}, {"no-mail", "deny", "group:mail", "conn-a"}}, "conn-a", "policy_deny", "policy_deny"},
		{"a group the owner is not in", owner, []string{"other"}, nil, []ownerRule{named}, "conn-a", "no_matching_policy", "no_matching_policy"},
		{"a deny for a group only the linked identity has", owner, mail, linked("blocked"), []ownerRule{named, {"blocked", "deny", "group:blocked", "conn-a"}}, "conn-a", "policy_deny", "policy_deny"},
		{"a chat session of the same user", discord, mail, linked("members"), []ownerRule{named}, "conn-a", "no_matching_policy", "no_matching_policy"},
		{"an owner the bundle does not name", &SessionSubject{UserID: "user-bob", Source: "installation_owner", ExternalID: "user-bob", Status: SubjectLinked}, mail, nil, []ownerRule{named}, "conn-a", "subject_unlinked", "subject_unlinked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := ownerGroupBundle(t, now, tc.subjectGroups, tc.identities, tc.rules...)
			capability, resource := "", ""
			if tc.connector != "" {
				capability, resource = "message.search", "users/me"
			}
			check := func(kind string, d Decision, want string) {
				t.Helper()
				got := d.ReasonCode
				if d.Outcome == "allow" {
					got = "allow"
				}
				if got != want {
					t.Errorf("%s = %+v, want %s", kind, d, want)
				}
			}
			check("call", v.EvaluateV2HarnessToolForTarget(ownerGroupTool, "", tc.connector, capability, resource, tc.subject, now), tc.call)
			check("release", v.EvaluateV2HarnessToolRelease(ownerGroupTool, "", tc.connector, capability, resource, tc.subject, now), tc.release)
		})
	}
}

// A connector-bound tool's plan is decided with the same owner groups.
func TestEvaluateV2PlanUsesTheOwnersSubjectGroups(t *testing.T) {
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	owner := &SessionSubject{UserID: "user-alice", Source: "installation_owner", ExternalID: "user-alice", Status: SubjectLinked}
	discord := &SessionSubject{UserID: "user-alice", Source: "discord", ExternalID: "ext-alice", Status: SubjectLinked}
	linked := func(groups ...string) []Identity {
		return []Identity{{Source: "discord", ExternalID: "ext-alice", UserID: "user-alice", Status: SubjectLinked, Groups: groups}}
	}
	// rule is one check per capability of the tool's plan.
	rule := func(effect, principal, connector string) []any {
		var checks []any
		for _, capability := range []string{"pull_request.read", "check.read"} {
			check := v2Permit(effect+"-"+principal+"-"+capability, capability).(map[string]any)
			check["effect"] = effect
			selector := check["selector"].(map[string]any)
			selector["source_principal"], selector["connector_id"] = principal, connector
			checks = append(checks, check)
		}
		return checks
	}
	groupPermit := rule("permit", "group:mail", "conn-a")

	for _, tc := range []struct {
		name          string
		subject       *SessionSubject
		subjectGroups []string
		identities    []Identity
		checks        []any
		want          string // "allow", or the deny reason code
	}{
		{"a group permit", owner, []string{"mail"}, nil, groupPermit, "allow"},
		{"a group deny beats a permit for the user", owner, []string{"mail"}, nil, append(rule("permit", "user:user-alice", "conn-a"), rule("deny", "group:mail", "conn-a")...), "policy_deny"},
		{"a group permit for another connector", owner, []string{"mail"}, nil, rule("permit", "group:mail", "conn-b"), "no_matching_policy"},
		{"a permit for one of two capabilities", owner, []string{"mail"}, nil, groupPermit[:1], "no_matching_policy"},
		{"a group the owner is not in", owner, []string{"other"}, nil, groupPermit, "no_matching_policy"},
		{"a deny for a group only the linked identity has", owner, []string{"mail"}, linked("blocked"), append(rule("deny", "group:blocked", "conn-a"), groupPermit...), "policy_deny"},
		{"a chat session of the same user", discord, []string{"mail"}, linked("members"), groupPermit, "no_matching_policy"},
		{"an owner the bundle does not name", &SessionSubject{UserID: "user-bob", Source: "installation_owner", ExternalID: "user-bob", Status: SubjectLinked}, []string{"mail"}, nil, groupPermit, "subject_unlinked"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := v2ToolBundle(t, now, tc.checks)
			v.Payload.Identities = append([]Identity{}, tc.identities...)
			v.Payload.Subject = &InstallationSubject{UserID: "user-alice", Groups: tc.subjectGroups}
			d := v.EvaluateV2Plan("github.review_pr", "agent-a", tc.subject, v2TestPlanOps(), now)
			got := d.ReasonCode
			if d.Outcome == "allow" {
				got = "allow"
			}
			if got != tc.want {
				t.Fatalf("decision = %+v, want %s", d, tc.want)
			}
		})
	}
}
