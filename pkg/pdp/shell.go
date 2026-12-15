package pdp

import (
	"context"
	"strconv"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/shellpolicy"
)

// AuthorizeShell applies v2 shell-prefix policies to a deliberately small
// shell grammar: simple commands joined with && || ; |. Every stage is
// evaluated on its own and the results combine with precedence
// deny > unmatched > allow, so one denied stage denies the whole line and one
// unmatched stage leaves the line unmatched for the caller to defer. Subject
// and membership come only from the live local session and verified bundle;
// agentID must be the daemon's trusted default assignment.
func (e *Evaluator) AuthorizeShell(ctx context.Context, sessionID, command, agentID string) (Decision, error) {
	return e.AuthorizeShellForKind(ctx, sessionID, "pi", command, agentID)
}

// AuthorizeShellForKind is AuthorizeShell for the harness kind whose shell the
// local PDP decides (the bundle registry's shell_tool): harness:<kind>
// policy sources match that kind.
func (e *Evaluator) AuthorizeShellForKind(ctx context.Context, sessionID, kind, command, agentID string) (Decision, error) {
	if err := ctx.Err(); err != nil {
		return Decision{}, err
	}
	current, ok, reason := e.sessionSnapshot(sessionID)
	if !ok {
		return sessionDenial(reason), nil
	}
	if agentID == "" {
		return decisionWithSubject(Decision{ReasonCode: ReasonAgentNotAssigned, DenySource: "registry", Reason: "the trusted default agent is unavailable"}, current), nil
	}
	stages, syntaxCode, syntaxStage := shellpolicy.ParseWithStage(command)
	v, state, err := e.check()
	if err != nil {
		return decisionWithSubject(stateDenial(state), current), nil
	}
	subject := sessionPolicySubject(current)
	now := e.now().UTC()
	if syntaxCode != "" {
		return decisionWithSubject(e.decideUnparseable(v, string(state), kind, command, agentID, subject, now, string(syntaxCode), syntaxStage), current), nil
	}
	decision, stage := shellpolicy.EvaluateWithStage(stages, func(argv []string) (policybundle.Decision, shellpolicy.Verdict) {
		d := v.EvaluateV2ShellForKind(kind, argv, agentID, subject, now)
		switch {
		case d.Outcome == "allow":
			return d, shellpolicy.Allow
		case d.ReasonCode == "no_matching_policy":
			return d, shellpolicy.Unmatched
		default:
			return d, shellpolicy.Deny
		}
	})
	return decisionWithSubject(Decision{
		Allow: decision.Outcome == "allow", Reason: stageReason(stage, decision.Reason), ReasonCode: ReasonCode(decision.ReasonCode),
		ShellStage: stage,
		DenySource: denySource(ReasonCode(decision.ReasonCode)), PolicyID: decision.PolicyID,
		BundleVersion: v.Payload.BundleVersion, BundleDigest: v.Digest,
		PolicyRevision: v.Payload.PolicyRevision, BundleState: string(state),
	}, current), nil
}

// decideUnparseable decides a line the parser refused. Kei cannot tell which
// commands it runs, so no policy can allow it. It stays denied when a deny
// target of the effective policy appears anywhere in it (any candidate command
// the loose scan finds is denied by policy, or the subject itself is refused);
// otherwise it is unmatched, so the harness's own default applies.
func (e *Evaluator) decideUnparseable(v *policybundle.Verified, state, kind, command, agentID string, subject *policybundle.SessionSubject, now time.Time, syntaxCode string, stage int) Decision {
	bundle := Decision{
		BundleVersion: v.Payload.BundleVersion, BundleDigest: v.Digest,
		PolicyRevision: v.Payload.PolicyRevision, BundleState: state,
	}
	for _, argv := range shellpolicy.CandidateCommands(command) {
		d := v.EvaluateV2ShellForKind(kind, argv, agentID, subject, now)
		if d.Outcome == "allow" || d.ReasonCode == string(ReasonNoMatchingPolicy) {
			continue
		}
		bundle.ReasonCode, bundle.DenySource, bundle.PolicyID = ReasonCode(d.ReasonCode), denySource(ReasonCode(d.ReasonCode)), d.PolicyID
		bundle.ShellStage = stage
		if d.PolicyID == "" {
			// The subject or bundle refuses every command: keep that reason.
			bundle.Reason = stageReason(stage, d.Reason)
			return bundle
		}
		target, _ := v.HarnessPolicyDst(d.PolicyID)
		bundle.Reason = stageReason(stage, syntaxCode+"; denied by policy "+d.PolicyID+" ("+target+"), which appears in a line Kei cannot parse")
		return bundle
	}
	bundle.ReasonCode, bundle.SyntaxCode, bundle.ShellStage, bundle.Unparsed = ReasonUnsupportedShellSyntax, syntaxCode, stage, true
	bundle.DenySource = "policy"
	bundle.Reason = stageReason(stage, syntaxCode+"; Kei cannot parse this line, so no policy decided it (unmatched); "+unsupportedShellReason)
	return bundle
}

// unsupportedShellReason names what is supported so a denied agent can rewrite
// the command instead of retrying it.
const unsupportedShellReason = "use one command, or commands joined with && || ; | or newlines; redirects other than 2>&1 and /dev/null, subshells, substitutions and globs are not supported"

// stageReason prefixes a deny or unmatched reason with the 1-based stage that
// decided it. The audit record keeps the reason, so it names the failing stage
// and construct; it never holds command text. Stage 0 (allowed) is unchanged.
func stageReason(stage int, reason string) string {
	if stage == 0 {
		return reason
	}
	return "shell stage " + strconv.Itoa(stage) + ": " + reason
}

// ShellKindForTool returns the harness kind whose shell command line the local
// PDP decides when tool is that kind's shell tool. The generic "shell" tool is
// always kind pi's. Any other tool is a shell tool only when the verified
// bundle carries a harness kind registry that names it as a kind's shell_tool;
// with no registry, or no bundle yet, the legacy pi.bash is not one.
func (e *Evaluator) ShellKindForTool(tool string) (kind string, ok bool) {
	if tool == "shell" {
		return "pi", true
	}
	v, found := e.Bundle()
	if !found || len(v.Payload.HarnessKinds) == 0 {
		return "", false
	}
	k, ok := v.Payload.HarnessKindForShellTool(tool)
	return k.Kind, ok
}
