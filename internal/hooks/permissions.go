package hooks

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/auditcrypto"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/diagnostics"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/shellword"
	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
	"github.com/google/uuid"
)

type permissionEvent struct {
	Schema            string `json:"schema"`
	EventClass        string `json:"event_class"`
	HarnessID         string `json:"harness_id"`
	HarnessKind       string `json:"harness_kind"`
	HarnessRegistered bool   `json:"harness_registered"`
	HarnessSessionID  string `json:"harness_session_id,omitempty"`
	// SessionID is the kei-proxy daemon session the harness runs in
	// (--session or $KEI_SESSION_ID), not the harness's own session.
	SessionID string `json:"session_id,omitempty"`
	// SessionSource is "pid_fallback" when HarnessSessionID is the parent
	// pid because the harness gave no session ID. The daemon's session
	// resolver never persists such a session (ADR-054 §2): pids are reused.
	SessionSource string `json:"session_source,omitempty"`
	// AgentID and AgentType name the Claude Code subagent that made the call
	// (empty for the main agent). The daemon's collector turns them into a
	// child run (ADR-054 §3); the flush mappers never forward them as is.
	AgentID   string `json:"agent_id,omitempty"`
	AgentType string `json:"agent_type,omitempty"`
	// SpawnedBy is the harness that launched this harness, from the three
	// KEI_PARENT variables (eng spec spawned-harness-subagent §3); a partial
	// or malformed set is ignored (§7). Spool-only: the flush mappers never
	// forward it as is — the collector turns it into the spawned linkage.
	SpawnedBy      *spawnedByField `json:"spawned_by,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	Phase          string          `json:"phase"`
	Tool           string          `json:"tool"`
	Skill          string          `json:"skill,omitempty"`
	ArgsDigest     string          `json:"args_digest"`
	DigestKeyID    string          `json:"digest_key_id,omitempty"`
	ArgsCiphertext string          `json:"args_ciphertext,omitempty"`
	// ArgsStatus says why the arguments are incomplete; such a record has no
	// ciphertext.
	ArgsStatus       string   `json:"args_status,omitempty"`
	RecipientKeyIDs  []string `json:"recipient_key_ids,omitempty"`
	NativeDecision   string   `json:"native_decision"`
	Argv0            string   `json:"argv0,omitempty"`
	ResourcesTouched []string `json:"resources_touched,omitempty"`
	Failed           bool     `json:"failed,omitempty"`
	// Result is how the call ended, on a post record whose callback says
	// so (postResult). The flush mappers never forward it as is.
	Result     *postResult `json:"result,omitempty"`
	ObservedAt time.Time   `json:"observed_at"`
}

// spawnedByField is the spawned_by spool field: the three KEI_PARENT
// values, verbatim from the environment or the flags.
type spawnedByField struct {
	InstallationID string `json:"installation_id"`
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
}

// spawnedByFrom accepts the three parent variables, from the flags or the
// environment. All three must be present and well formed (§7): the
// installation in the lowercase hyphenated UUID form, the trace session and
// the run as UUIDv7. Anything else is ignored, so a spawned_by field only
// appears when the daemon can trust the parent.
func spawnedByFrom(installation, traceSession, agentRun string) *spawnedByField {
	if installation == "" || traceSession == "" || agentRun == "" {
		return nil
	}
	inst, err := uuid.Parse(installation)
	if err != nil || inst.String() != installation || (inst.Version() != 4 && inst.Version() != 7) {
		return nil
	}
	session, err := traceref.ParseID(traceSession)
	if err != nil || session.String() != traceSession {
		return nil
	}
	run, err := traceref.ParseID(agentRun)
	if err != nil || run.String() != agentRun {
		return nil
	}
	return &spawnedByField{InstallationID: installation, TraceSessionID: traceSession, AgentRunID: agentRun}
}

// pidFallbackSource is session_source for a session keyed by the parent pid
// (sessionid.SourcePIDFallback).
const pidFallbackSource = "pid_fallback"

// Run dispatches the report-only permission hook CLI. Every harness-facing
// invocation returns zero, including malformed input and spool failures.
//
// It accepts two forms:
//   - hook report <kind> --harness <id>   (kept for backward compat)
//   - hook <kind> --harness <id>          (rendered hook contract, see HookSpec)
//
// For unrecognised subcommands, it writes a one-line diagnostic to stderr
// and still returns zero so the harness never blocks on a hook invocation.
func Run(args []string, stdin io.Reader, stdout io.Writer, stderr io.Writer, cfg Config) int {
	if len(args) == 0 {
		return 0
	}
	if args[0] == "report" {
		return ReportPermissions(args[1:], stdin, stdout, cfg)
	}
	if validHarnessKindIn(cfg.RuntimeStateDir, args[0]) {
		return ReportPermissions(args, stdin, stdout, cfg)
	}
	fmt.Fprintf(stderr, "kei-proxy hook: unknown subcommand %q\n", args[0])
	return 0
}

// ReportPermissions records the harness's native tool decision without
// making or changing that decision. It always exits zero for a harness.
func ReportPermissions(args []string, stdin io.Reader, stdout io.Writer, cfg Config) int {
	if len(args) == 0 || !validHarnessKindIn(cfg.RuntimeStateDir, args[0]) {
		return 0
	}
	kind := args[0]
	flags := flag.NewFlagSet("hook report", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	harnessID := flags.String("harness", "", "registered harness id")
	sessionID := flags.String("session", session.IDFromEnv(), "kei-proxy daemon session id (default $KEI_SESSION_ID)")
	parentInstallation := flags.String("parent-installation", os.Getenv("KEI_PARENT_INSTALLATION_ID"),
		"installation of the harness that launched this one (default $KEI_PARENT_INSTALLATION_ID)")
	parentTraceSession := flags.String("parent-trace-session", os.Getenv("KEI_PARENT_TRACE_SESSION_ID"),
		"trace session of the harness that launched this one (default $KEI_PARENT_TRACE_SESSION_ID)")
	parentAgentRun := flags.String("parent-agent-run", os.Getenv("KEI_PARENT_AGENT_RUN_ID"),
		"run of the harness that launched this one (default $KEI_PARENT_AGENT_RUN_ID)")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 {
		return 0
	}
	spawnedBy := spawnedByFrom(*parentInstallation, *parentTraceSession, *parentAgentRun)
	newDigest := auditcrypto.PlainDigest
	if cfg.AuditCrypto != nil {
		newDigest = cfg.AuditCrypto.NewDigest
	}
	read, ok := readInput(stdin, newDigest)
	if !ok {
		return 0
	}
	in := read.ToolInput
	sessionSource := ""
	if in.SessionID == "" {
		in.SessionID = strconv.Itoa(os.Getppid())
		sessionSource = pidFallbackSource
	}
	recordDiagnosticOutcome(kind, in, cfg.Diagnostics)
	if event, ok := diagnosticOutcome(kind, in); ok && cfg.FirstPartyDiagnostics != nil {
		// Hooks carry no trace IDs: the daemon resolves them from the session
		// reference it already holds, so the hook always reports the zero value.
		cfg.FirstPartyDiagnostics.RecordToolOutcomeLog(event, diagnostics.TraceRef{})
	}
	digest := read.raw
	if read.argsStatus == "" {
		digest = newDigest()
		_, _ = digest.Write(read.canonical)
	}
	argsDigest, digestKeyID := digest.Sum()
	var argsCiphertext string
	var recipientKeyIDs []string
	if cfg.AuditCrypto != nil && read.argsStatus == "" {
		argsCiphertext, recipientKeyIDs = cfg.AuditCrypto.Encrypt(read.canonical)
	}
	phase := in.Phase
	if phase == "" {
		phase = "pre"
		if strings.EqualFold(in.EventName, "PostToolUse") {
			phase = "post"
		}
	}
	decision := in.NativeDecision
	if phase == "post" {
		decision = "executed"
	}
	if !validNativeDecision(phase, decision) {
		decision = "unknown"
	}
	if kind == "codex" && phase == "pre" && decision == "unknown" && cfg.CodexDecisionSource != nil {
		if native := cfg.CodexDecisionSource(context.Background(), in); validNativeDecision(phase, native) {
			decision = native
		}
	}
	tool, argv0 := reportedTool(in.ToolName, in.ToolInput)
	skill := activeSkillFor(kind, in.SessionID, in.ToolName, in.ToolInput, cfg.RuntimeStateDir)
	registered := harnessRegisteredFor(cfg.RuntimeStateDir, *harnessID, kind)
	if kind == "claude" && in.EventName != "" {
		ctx := newClaudeEventContext(in, kind, harnessID, sessionID, tool, argv0, skill, registered, argsDigest, digestKeyID, argsCiphertext, recipientKeyIDs)
		ctx.sessionSource = sessionSource
		ctx.spawnedBy = spawnedBy
		ctx.argsStatus = read.argsStatus
		ctx.namesNoCall = read.incomplete && (in.ToolUseID == "" || sessionSource == pidFallbackSource)
		return handleClaudeEvent(in, ctx, stdout, cfg)
	}
	if kind == "claude" && read.incomplete {
		// This may have been the event that says how an open call ended.
		markCallsLost(in.SessionID, sessionSource, cfg)
	}
	if in.ToolName == "" {
		handleSessionEvent(kind, in, cfg)
		return 0
	}
	resources := harnessResources(tool, argv0, in.CWD)
	event := permissionEvent{Schema: "kei.harness-tool-event/v1", EventClass: "harness_tool", HarnessID: *harnessID, HarnessKind: kind, HarnessRegistered: registered, HarnessSessionID: in.SessionID, SessionID: *sessionID, SessionSource: sessionSource, AgentID: in.AgentID, AgentType: in.AgentType, SpawnedBy: spawnedBy, ToolUseID: in.ToolUseID, Phase: phase, Tool: tool, Skill: skill, ArgsDigest: argsDigest, DigestKeyID: digestKeyID, ArgsCiphertext: argsCiphertext, ArgsStatus: read.argsStatus, RecipientKeyIDs: recipientKeyIDs, NativeDecision: decision, Argv0: argv0, ResourcesTouched: resources, ObservedAt: time.Now().UTC()}
	if kind == "codex" && phase == "post" {
		// Codex fires PostToolUse only after a successful call.
		event.Result = &postResult{DurationMs: validDuration(in.DurationMs)}
	}
	data, err := json.Marshal(event)
	if err == nil {
		WriteAudit(cfg, data)
	}
	if cfg.RuntimeStateDir != "" {
		if store, openErr := policybundle.OpenStore(cfg.RuntimeStateDir); openErr == nil && store.State() == policybundle.Expired && phase == "pre" {
			event.Phase, event.NativeDecision, event.ObservedAt = "entries_expired", "unknown", time.Now().UTC()
			if expiredEvent, marshalErr := json.Marshal(event); marshalErr == nil {
				WriteAudit(cfg, expiredEvent)
			}
			_ = writeNotice(stdout, kind, "Kei harness permissions have expired. Run `kei harness sync` to renew them.")
		}
	}
	if phase == "pre" && cfg.SubjectSource != nil && *sessionID != "" {
		ctx := session.WithID(context.Background(), *sessionID)
		if subject, subErr := cfg.SubjectSource.Subject(ctx); subErr == nil && subject == "" && !recentlyNudged(cfg.RuntimeStateDir, *sessionID) {
			_ = writeNotice(stdout, kind, "Kei: you're not signed in — run `kei login` so your calls are attributed and your user/group policies apply.")
			_ = markNudged(cfg.RuntimeStateDir, *sessionID)
		}
	}
	return 0
}

// recordDiagnosticOutcome projects only supported harness hook callbacks and
// maps an outcome only where the callback establishes one. It never uses tool
// input, results, commands, paths, permission decisions, or missing callbacks;
// diagnostics are a separate best-effort signal from audit.
func recordDiagnosticOutcome(kind string, in ToolInput, exporter *diagnostics.Exporter) {
	if exporter == nil {
		return
	}
	event, ok := diagnosticOutcome(kind, in)
	if ok {
		exporter.RecordToolOutcomeLog(event, diagnostics.TraceRef{})
	}
}

func diagnosticOutcome(kind string, in ToolInput) (diagnostics.ToolOutcome, bool) {
	if in.ToolName == "" {
		return diagnostics.ToolOutcome{}, false
	}
	var harness diagnostics.Harness
	outcome := diagnostics.OutcomeUnknown
	switch {
	case kind == "claude" && strings.EqualFold(in.EventName, "PostToolUse"):
		harness, outcome = diagnostics.HarnessClaudeCode, diagnostics.OutcomeSuccess
	case kind == "claude" && strings.EqualFold(in.EventName, "PostToolUseFailure"):
		harness, outcome = diagnostics.HarnessClaudeCode, diagnostics.OutcomeError
	case kind == "codex" && strings.EqualFold(in.EventName, "PostToolUse"):
		// Codex emits this callback only after successful execution. It has no
		// paired failure callback, so missing posts remain unclassified.
		harness, outcome = diagnostics.HarnessCodex, diagnostics.OutcomeSuccess
	case kind == "opencode" && strings.EqualFold(in.Phase, "post"):
		harness = diagnostics.HarnessOpenCode
		// OpenCode V2's after hook provides only a bounded completed/error
		// status. Older V1 callbacks and unknown values remain unclassified.
		switch in.ExecutionOutcome {
		case "success":
			outcome = diagnostics.OutcomeSuccess
		case "error":
			outcome = diagnostics.OutcomeError
		default:
			outcome = diagnostics.OutcomeUnknown
		}
	default:
		return diagnostics.ToolOutcome{}, false
	}
	tool, _ := reportedTool(in.ToolName, nil)
	// Use the known generic classification for shell tools, not argv0.
	if strings.EqualFold(in.ToolName, "bash") || strings.EqualFold(in.ToolName, "shell") || strings.EqualFold(in.ToolName, "exec_command") {
		tool = "shell"
	}
	event := diagnostics.ToolOutcome{Harness: harness, ToolName: tool, Outcome: outcome}
	if outcome == diagnostics.OutcomeError {
		event.ErrorCode = diagnostics.ErrorExecutionFailed
	}
	// Hook payloads do not provide a verified duration in these schemas.
	// RecordToolOutcomeLog therefore omits duration_ms rather than inventing 0.
	return event, true
}

// handleSessionEvent accepts a Codex or OpenCode session lifecycle event
// (SessionStart, Stop, SessionEnd; see the HAI-497 hook envelope). These
// carry no tool, so no harness_tool record is written: the collector would
// drop a tool-less record. SessionEnd closes the session's opencode skill
// attribution. Codex is deliberately not routed through the Claude
// pending-call inference: Codex fires PostToolUse only for successful calls,
// so closing undecided calls at Stop would record failed calls as denies.
func handleSessionEvent(kind string, in ToolInput, cfg Config) {
	if kind != "opencode" || cfg.RuntimeStateDir == "" || !strings.EqualFold(in.EventName, "SessionEnd") {
		return
	}
	if store, err := OpenActiveSkillStore(cfg.RuntimeStateDir); err == nil {
		_ = store.Clear(in.SessionID)
	}
}

func reportedTool(name string, raw json.RawMessage) (string, string) {
	tool, argv0 := name, ""
	if strings.EqualFold(name, "bash") || strings.EqualFold(name, "shell") || strings.EqualFold(name, "exec_command") {
		var args struct {
			Command string `json:"command"`
			Cmd     string `json:"cmd"`
		}
		_ = json.Unmarshal(raw, &args)
		command := args.Command
		if command == "" {
			command = args.Cmd
		}
		argv0 = shellword.Executable(command)
		tool = "shell"
	}
	return tool, argv0
}

// harnessResources records only the shell executable and a home-relative
// working directory. It never forwards command arguments or absolute home paths.
func harnessResources(tool, argv0, cwd string) []string {
	if tool != "shell" {
		return nil
	}
	var resources []string
	if argv0 != "" {
		executable := filepath.Base(argv0)
		if executable != "." && executable != string(filepath.Separator) {
			resources = append(resources, "shell:"+executable)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" || cwd == "" {
		return resources
	}
	relative, err := filepath.Rel(home, cwd)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.IsAbs(relative) {
		return resources
	}
	if relative == "." {
		relative = ""
	}
	relative = filepath.ToSlash(relative)
	dir := "~"
	if relative != "" {
		dir += "/" + relative
	}
	return append(resources, "cwd:"+dir)
}

// activeSkillFor returns the invoking skill to tag a reported tool call with.
// Attribution is opencode-only: when an opencode skill tool call is observed it
// sets the session's active skill, and every opencode tool call in that session
// (including the skill call itself) is tagged with it. Claude and codex have no
// discrete skill tool, so their skill is always empty.
func activeSkillFor(kind, sessionID, toolName string, toolInput json.RawMessage, stateDir string) string {
	if kind != "opencode" || sessionID == "" || stateDir == "" {
		return ""
	}
	store, err := OpenActiveSkillStore(stateDir)
	if err != nil {
		return ""
	}
	if skillName, ok := skillToolName(toolName, toolInput); ok {
		_ = store.Set(sessionID, skillName)
	}
	skill, _ := store.Get(sessionID)
	return skill
}

// skillToolName reports whether a tool call is an opencode skill invocation and
// returns the skill name from its input.
func skillToolName(name string, raw json.RawMessage) (string, bool) {
	if !strings.EqualFold(name, "skill") {
		return "", false
	}
	var input struct {
		Skill string `json:"skill"`
	}
	if json.Unmarshal(raw, &input) != nil || input.Skill == "" {
		return "", false
	}
	return input.Skill, true
}

// bundleKind maps a hook's short harness kind to the kind recorded in the
// policy bundle's harnesses[] (ADR-029). The rendered hook CLI uses short
// kinds (claude, codex, opencode, cursor, pi); the bundle records claude_code,
// codex, opencode, cursor and custom — `kei connect pi` registers Pi as a
// custom (SDK) harness. This is the single place that translates between the
// two.
var bundleKind = map[string]string{
	"claude":   "claude_code",
	"codex":    "codex",
	"opencode": "opencode",
	"cursor":   "cursor",
	"pi":       "custom",
}

// harnessRegistered reports whether the bundle's registered harnesses include
// harnessID under the bundle kind for the hook's short kind.
func harnessRegistered(harnesses []policybundle.Harness, harnessID, kind string) bool {
	want, ok := bundleKind[kind]
	return ok && harnessRegisteredAs(harnesses, harnessID, want)
}

func harnessRegisteredAs(harnesses []policybundle.Harness, harnessID, want string) bool {
	if want == "" || harnessID == "" {
		return false
	}
	for _, h := range harnesses {
		if h.AgentID == harnessID && h.Kind == want {
			return true
		}
	}
	return false
}

// registryKindForShortName maps a hook's short name to the bundle kind the
// persisted bundle's registry declares for it. Report-only: no bundle, no
// registry or an unreadable one report not found.
func registryKindForShortName(stateDir, short string) (string, bool) {
	if stateDir == "" || short == "" {
		return "", false
	}
	store, err := policybundle.OpenStore(stateDir)
	if err != nil {
		return "", false
	}
	kinds, err := store.HarnessKinds(time.Now())
	if err != nil {
		return "", false
	}
	for _, k := range kinds {
		if k.ShortName == short {
			return k.Kind, true
		}
	}
	return "", false
}

// harnessRegisteredFor reports whether the persisted policy bundle lists
// harnessID as a registered harness of the given short kind. It is
// report-only: a missing, unreadable, invalid, or expired bundle yields false,
// and it never fails the hook.
func harnessRegisteredFor(stateDir, harnessID, kind string) bool {
	if stateDir == "" || harnessID == "" {
		return false
	}
	store, err := policybundle.OpenStore(stateDir)
	if err != nil {
		return false
	}
	harnesses, err := store.Harnesses(time.Now())
	if err != nil {
		return false
	}
	if want, ok := registryKindForShortName(stateDir, kind); ok {
		return harnessRegisteredAs(harnesses, harnessID, want)
	}
	return harnessRegistered(harnesses, harnessID, kind)
}
