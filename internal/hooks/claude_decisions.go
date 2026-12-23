package hooks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/session"
	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

type pendingCall struct {
	ToolUseID  string `json:"tool_use_id"`
	ToolName   string `json:"tool_name"`
	ArgsDigest string `json:"args_digest"`
	// DigestKeyID is the key ArgsDigest was computed under; empty for a
	// plain sha256 digest and for calls stored before it was recorded.
	DigestKeyID string `json:"digest_key_id,omitempty"`
	// ArgsCiphertext is the args encrypted to the organization's audit keys,
	// RecipientKeyIDs, for the record that closes the call. Plaintext args are
	// never stored. Both are dropped once the call is decided (decide).
	ArgsCiphertext  string   `json:"args_ciphertext,omitempty"`
	RecipientKeyIDs []string `json:"recipient_key_ids,omitempty"`
	// ArgsStatus is why the arguments are incomplete; empty when they are not.
	ArgsStatus string `json:"args_status,omitempty"`
	// Lost is set when an event that may say how this call ended cannot be
	// matched to it: that event, or the call's own first one, did not say
	// which call it was about.
	Lost bool `json:"lost,omitempty"`
	// Argv0 and ResourcesTouched are the pre record's: the shell executable
	// and home-relative directory, never arguments. The closing record
	// repeats them; dropped once the call is decided.
	Argv0            string   `json:"argv0,omitempty"`
	ResourcesTouched []string `json:"resources_touched,omitempty"`
	// AgentID and AgentType name the subagent that made the call, so a
	// record that a later main-agent event (Stop) closes still names it.
	AgentID   string    `json:"agent_id,omitempty"`
	AgentType string    `json:"agent_type,omitempty"`
	Asked     bool      `json:"asked"`
	Executed  bool      `json:"executed"`
	Decided   bool      `json:"decided"`
	CreatedAt time.Time `json:"created_at"`
}

// maxPendingCiphertext is the largest ciphertext kept with an open call: the
// size of a whole request to the catalog. The state file is rewritten on every
// hook call, and the call's first record already has the ciphertext.
const maxPendingCiphertext = 1 << 20

// decide marks the call decided. No later record is built from it, and the
// state file is rewritten on every hook call, so its ciphertext and command
// description go.
func (pc *pendingCall) decide() {
	pc.Decided = true
	pc.ArgsCiphertext, pc.RecipientKeyIDs = "", nil
	pc.Argv0, pc.ResourcesTouched = "", nil
}

// sameCall reports whether pc and other are the same call. A hook registered
// twice stores a call twice under one ID, and those copies are one call. Calls
// without an ID are told apart by their time. A call's position is not an
// identity: hooks of one session run at the same time and drop calls.
func (pc pendingCall) sameCall(other pendingCall) bool {
	if pc.ToolUseID != other.ToolUseID {
		return false
	}
	return pc.ToolUseID != "" || pc.CreatedAt.Equal(other.CreatedAt)
}

type claudeSessionCalls struct {
	Calls []pendingCall `json:"calls"`
	// LastDropped is the newest CreatedAt of the calls dropped from Calls. It
	// keeps a session in use from looking stale because of one old open call.
	LastDropped time.Time `json:"last_dropped,omitzero"`
}

type claudeDecisionState struct {
	Sessions map[string]*claudeSessionCalls `json:"sessions"`
	version  int
}

const claudeDecisionFile = "claude-decisions.json"
const claudeDecisionLock = "claude-decisions.lock"

type ClaudeDecisionStore struct {
	dir      string
	path     string
	lockPath string
	mu       sync.Mutex
}

func OpenClaudeDecisionStore(dir string) (*ClaudeDecisionStore, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("runtime state directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create runtime state directory: %w", err)
	}
	return &ClaudeDecisionStore{
		dir:      dir,
		path:     filepath.Join(dir, claudeDecisionFile),
		lockPath: filepath.Join(dir, claudeDecisionLock),
	}, nil
}

func (s *ClaudeDecisionStore) load() (claudeDecisionState, error) {
	st := claudeDecisionState{Sessions: map[string]*claudeSessionCalls{}}
	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, fmt.Errorf("read claude decision state: %w", err)
	}
	if len(data) == 0 {
		return st, nil
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return st, fmt.Errorf("parse claude decision state: %w", err)
	}
	if st.Sessions == nil {
		st.Sessions = map[string]*claudeSessionCalls{}
	}
	for k, v := range st.Sessions {
		if v == nil {
			st.Sessions[k] = &claudeSessionCalls{}
		}
	}
	return st, nil
}

func (s *ClaudeDecisionStore) save(st claudeDecisionState) error {
	data, err := json.Marshal(st)
	if err != nil {
		return fmt.Errorf("marshal claude decision state: %w", err)
	}
	tmp, err := os.CreateTemp(s.dir, "claude-decisions.tmp-")
	if err != nil {
		return fmt.Errorf("create temp claude decision state: %w", err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, s.path)
}

func (s *ClaudeDecisionStore) withLock(fn func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open claude decision lock: %w", err)
	}
	defer func() { _ = f.Close() }()
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		return fmt.Errorf("lock claude decision state: %w", err)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func (s *ClaudeDecisionStore) withLockReadonly(fn func(claudeDecisionState) error) error {
	return s.withLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		return fn(st)
	})
}

func (s *ClaudeDecisionStore) withLockReadWrite(fn func(*claudeDecisionState) error) error {
	return s.withLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		if err := fn(&st); err != nil {
			return err
		}
		return s.save(st)
	})
}

func (s *ClaudeDecisionStore) Add(sessionID string, call pendingCall) error {
	return s.withLockReadWrite(func(st *claudeDecisionState) error {
		sess, ok := st.Sessions[sessionID]
		if !ok {
			sess = &claudeSessionCalls{}
			st.Sessions[sessionID] = sess
		}
		sess.Calls = append(sess.Calls, call)
		return nil
	})
}

// FindOldestPending returns the oldest call of the session that is still open
// with this tool and digest, or nil.
func (s *ClaudeDecisionStore) FindOldestPending(sessionID, toolName, argsDigest string) (*pendingCall, error) {
	var found *pendingCall
	err := s.withLockReadonly(func(st claudeDecisionState) error {
		if sess, ok := st.Sessions[sessionID]; ok {
			if i := sess.firstOpen(pendingWith(toolName, argsDigest)); i >= 0 {
				found = &sess.Calls[i]
			}
		}
		return nil
	})
	return found, err
}

// pendingWith matches a call that was neither asked about nor decided.
func pendingWith(toolName, argsDigest string) func(pendingCall) bool {
	return func(pc pendingCall) bool {
		return !pc.Asked && pc.ToolName == toolName && pc.ArgsDigest == argsDigest
	}
}

// firstOpen returns the position of the first undecided call that matches, or
// -1. A call is decided when any copy of it is: older hooks marked one copy.
func (sess *claudeSessionCalls) firstOpen(match func(pendingCall) bool) int {
	return slices.IndexFunc(sess.Calls, func(pc pendingCall) bool {
		return match(pc) && !slices.ContainsFunc(sess.Calls, func(other pendingCall) bool {
			return other.Decided && other.sameCall(pc)
		})
	})
}

// Decide writes the final decision of the session's first open call that
// matches, if there is one. write runs under the store's lock, so of two hooks
// that close one call at the same time only the first writes. When write
// returns true the call is dropped, else it stays, marked decided. A hook
// killed after write leaves the call open: its decision can then be written
// again, but is never lost.
func (s *ClaudeDecisionStore) Decide(sessionID string, match func(pendingCall) bool, write func(pendingCall) (drop bool)) error {
	return s.withLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		sess, ok := st.Sessions[sessionID]
		if !ok {
			return nil
		}
		i := sess.firstOpen(match)
		if i < 0 {
			return nil
		}
		call := sess.Calls[i]
		if write(call) {
			st.drop(sessionID, call)
		} else {
			sess.change(call, (*pendingCall).decide)
		}
		return s.save(st)
	})
}

// MarkLost marks the open calls of a session, or of every session when the
// session is not known, as calls whose end may have been missed.
func (s *ClaudeDecisionStore) MarkLost(sessionID string) error {
	return s.withLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		marked := false
		for id, sess := range st.Sessions {
			if sessionID != "" && id != sessionID {
				continue
			}
			for i := range sess.Calls {
				if pc := &sess.Calls[i]; !pc.Decided && !pc.Lost {
					pc.Lost, marked = true, true
				}
			}
		}
		if !marked {
			return nil
		}
		return s.save(st)
	})
}

func (s *ClaudeDecisionStore) MarkAsked(sessionID string, call pendingCall) error {
	return s.update(sessionID, call, func(pc *pendingCall) { pc.Asked = true })
}

func (s *ClaudeDecisionStore) MarkExecuted(sessionID string, call pendingCall) error {
	return s.update(sessionID, call, func(pc *pendingCall) { pc.Executed = true })
}

func (s *ClaudeDecisionStore) update(sessionID string, call pendingCall, change func(*pendingCall)) error {
	return s.withLockReadWrite(func(st *claudeDecisionState) error {
		sess, ok := st.Sessions[sessionID]
		if !ok {
			return fmt.Errorf("session %q not found", sessionID)
		}
		sess.change(call, change)
		return nil
	})
}

// change applies fn to every copy of call.
func (sess *claudeSessionCalls) change(call pendingCall, fn func(*pendingCall)) {
	for i := range sess.Calls {
		if sess.Calls[i].sameCall(call) {
			fn(&sess.Calls[i])
		}
	}
}

// Drop removes every copy of a finished call. Call it only when the records
// that close the call are in the audit queue.
func (s *ClaudeDecisionStore) Drop(sessionID string, call pendingCall) error {
	return s.withLock(func() error {
		st, err := s.load()
		if err != nil {
			return err
		}
		if !st.drop(sessionID, call) {
			return nil
		}
		return s.save(st)
	})
}

// drop removes the session with its last call, in the same write: an empty
// session counts as stale, and deleting it later could take a call that another
// hook added in between.
func (st *claudeDecisionState) drop(sessionID string, call pendingCall) (dropped bool) {
	sess, ok := st.Sessions[sessionID]
	if !ok {
		return false
	}
	sess.Calls = slices.DeleteFunc(sess.Calls, func(pc pendingCall) bool {
		if !pc.sameCall(call) {
			return false
		}
		dropped = true
		if pc.CreatedAt.After(sess.LastDropped) {
			sess.LastDropped = pc.CreatedAt
		}
		return true
	})
	if len(sess.Calls) == 0 {
		delete(st.Sessions, sessionID)
	}
	return dropped
}

func (s *ClaudeDecisionStore) UndecidedCalls(sessionID string) ([]pendingCall, error) {
	var calls []pendingCall
	err := s.withLockReadonly(func(st claudeDecisionState) error {
		sess, ok := st.Sessions[sessionID]
		if !ok {
			return nil
		}
		for _, pc := range sess.Calls {
			if !pc.Decided {
				calls = append(calls, pc)
			}
		}
		return nil
	})
	return calls, err
}

func (s *ClaudeDecisionStore) DeleteSession(sessionID string) error {
	return s.withLockReadWrite(func(st *claudeDecisionState) error {
		delete(st.Sessions, sessionID)
		return nil
	})
}

// StaleSessionIDs returns session IDs where every call, dropped ones included,
// is older than the given duration, or sessions with no calls at all.
func (s *ClaudeDecisionStore) StaleSessionIDs(olderThan time.Duration) ([]string, error) {
	cutoff := time.Now().UTC().Add(-olderThan)
	var ids []string
	err := s.withLockReadonly(func(st claudeDecisionState) error {
		for sid, sess := range st.Sessions {
			if sess == nil || len(sess.Calls) == 0 {
				ids = append(ids, sid)
				continue
			}
			allBefore := !sess.LastDropped.After(cutoff)
			for _, pc := range sess.Calls {
				if pc.CreatedAt.IsZero() || pc.CreatedAt.After(cutoff) {
					allBefore = false
					break
				}
			}
			if allBefore {
				ids = append(ids, sid)
			}
		}
		return nil
	})
	return ids, err
}

func (s *ClaudeDecisionStore) AllSessionIDs() ([]string, error) {
	var ids []string
	err := s.withLockReadonly(func(st claudeDecisionState) error {
		for sid := range st.Sessions {
			ids = append(ids, sid)
		}
		return nil
	})
	return ids, err
}

type claudeEventContext struct {
	kind             string
	harnessID        string
	harnessSessionID string
	sessionID        string
	sessionSource    string
	agentID          string
	agentType        string
	// spawnedBy is the harness that launched this one (eng spec
	// spawned-harness-subagent §3), already validated; nil means none.
	spawnedBy        *spawnedByField
	tool             string
	argv0            string
	skill            string
	registered       bool
	argsDigest       string
	digestKeyID      string
	argsCiphertext   string
	argsStatus       string
	recipientKeyIDs  []string
	resourcesTouched []string
	// namesNoCall is set when the event's session or tool_use_id could not be
	// read.
	namesNoCall bool
}

func newClaudeEventContext(in ToolInput, kind string, harnessID, sessionID *string, tool, argv0, skill string, registered bool, argsDigest, digestKeyID, argsCiphertext string, recipientKeyIDs []string) claudeEventContext {
	return claudeEventContext{
		kind:             kind,
		harnessID:        *harnessID,
		harnessSessionID: in.SessionID,
		sessionID:        *sessionID,
		agentID:          in.AgentID,
		agentType:        in.AgentType,
		tool:             tool,
		argv0:            argv0,
		skill:            skill,
		registered:       registered,
		argsDigest:       argsDigest,
		digestKeyID:      digestKeyID,
		argsCiphertext:   argsCiphertext,
		resourcesTouched: harnessResources(tool, argv0, in.CWD),
		recipientKeyIDs:  recipientKeyIDs,
	}
}

func writeEvent(ctx claudeEventContext, phase, nativeDecision string, toolUseID string, failed bool, cfg Config) error {
	return writeEventResult(ctx, phase, nativeDecision, toolUseID, failed, nil, cfg)
}

// writeEventResult is writeEvent for a post record that carries the call's
// result. It returns nil once the record is in the audit queue.
func writeEventResult(ctx claudeEventContext, phase, nativeDecision string, toolUseID string, failed bool, result *postResult, cfg Config) error {
	ev := permissionEvent{
		Schema:            "kei.harness-tool-event/v1",
		EventClass:        "harness_tool",
		HarnessID:         ctx.harnessID,
		HarnessKind:       ctx.kind,
		HarnessRegistered: ctx.registered,
		HarnessSessionID:  ctx.harnessSessionID,
		SessionID:         ctx.sessionID,
		SessionSource:     ctx.sessionSource,
		AgentID:           ctx.agentID,
		AgentType:         ctx.agentType,
		SpawnedBy:         ctx.spawnedBy,
		ToolUseID:         toolUseID,
		Phase:             phase,
		Tool:              ctx.tool,
		Skill:             ctx.skill,
		ArgsDigest:        ctx.argsDigest,
		DigestKeyID:       ctx.digestKeyID,
		ArgsCiphertext:    ctx.argsCiphertext,
		ArgsStatus:        ctx.argsStatus,
		RecipientKeyIDs:   ctx.recipientKeyIDs,
		NativeDecision:    nativeDecision,
		ResourcesTouched:  ctx.resourcesTouched,
		Argv0:             ctx.argv0,
		ObservedAt:        time.Now().UTC(),
	}
	if failed {
		ev.Failed = true
	}
	ev.Result = result
	data, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return appendAudit(cfg, data)
}

func handleClaudeEvent(in ToolInput, ctx claudeEventContext, stdout io.Writer, cfg Config) int {
	eventName := strings.ToLower(in.EventName)
	switch eventName {
	case "pretooluse":
		return handleClaudePreToolUse(in, ctx, stdout, cfg)
	case "posttooluse", "posttoolusefailure":
		return handleClaudePostToolUse(in, ctx, cfg)
	case "permissionrequest":
		return handleClaudePermissionRequest(in, ctx, cfg)
	case "permissiondenied":
		return handleClaudePermissionDenied(in, ctx, cfg)
	case "stop":
		return handleClaudeStop(in, ctx, cfg)
	case "sessionend":
		return handleClaudeSessionEnd(in, ctx, cfg)
	default:
		return 0
	}
}

func handleClaudePreToolUse(in ToolInput, ctx claudeEventContext, stdout io.Writer, cfg Config) int {
	if store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir); err == nil {
		closeStaleSessions(store, ctx, cfg)
		call := pendingCall{
			ToolUseID:        in.ToolUseID,
			ToolName:         ctx.tool,
			ArgsDigest:       ctx.argsDigest,
			DigestKeyID:      ctx.digestKeyID,
			ArgsCiphertext:   ctx.argsCiphertext,
			ArgsStatus:       ctx.argsStatus,
			RecipientKeyIDs:  ctx.recipientKeyIDs,
			Argv0:            ctx.argv0,
			ResourcesTouched: ctx.resourcesTouched,
			AgentID:          ctx.agentID,
			AgentType:        ctx.agentType,
			Lost:             ctx.namesNoCall,
			CreatedAt:        time.Now().UTC(),
		}
		if len(call.ArgsCiphertext) > maxPendingCiphertext {
			call.ArgsCiphertext, call.RecipientKeyIDs, call.ArgsStatus = "", nil, ciphertextTooLarge
		}
		_ = store.Add(in.SessionID, call)
	}
	_ = writeEvent(ctx, "pre", "unknown", in.ToolUseID, false, cfg)
	if cfg.RuntimeStateDir != "" {
		if bundleStore, openErr := policybundle.OpenStore(cfg.RuntimeStateDir); openErr == nil && bundleStore.State() == policybundle.Expired {
			_ = writeEvent(ctx, "entries_expired", "unknown", in.ToolUseID, false, cfg)
			_ = writeNotice(stdout, ctx.kind, "Kei harness permissions have expired. Run `kei harness sync` to renew them.")
		}
	}
	if ctx.sessionID != "" && cfg.SubjectSource != nil {
		if subject, subErr := cfg.SubjectSource.Subject(session.WithID(context.Background(), ctx.sessionID)); subErr == nil && subject == "" && !recentlyNudged(cfg.RuntimeStateDir, ctx.sessionID) {
			_ = writeNotice(stdout, ctx.kind, "Kei: you're not signed in — run `kei login` so your calls are attributed and your user/group policies apply.")
			_ = markNudged(cfg.RuntimeStateDir, ctx.sessionID)
		}
	}
	return 0
}

func handleClaudePostToolUse(in ToolInput, ctx claudeEventContext, cfg Config) int {
	failed := strings.EqualFold(in.EventName, "PostToolUseFailure")
	result := claudePostResult(in)
	store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir)
	if err != nil {
		_ = writeEventResult(ctx, "post", "executed", in.ToolUseID, failed, result, cfg)
		return 0
	}
	closeStaleSessions(store, ctx, cfg)
	if ctx.namesNoCall {
		markCallsLost(in.SessionID, ctx.sessionSource, cfg)
		_ = writeEventResult(ctx, "post", "executed", in.ToolUseID, failed, result, cfg)
		return 0
	}

	call := pendingCall{ToolUseID: in.ToolUseID}
	var decisionErr error
	// The call stays, marked decided, until its post record is queued: a hook
	// killed in between must not leave an open call, which Stop would close as
	// denied.
	_ = store.Decide(in.SessionID, func(pc pendingCall) bool { return pc.ToolUseID == in.ToolUseID }, func(pc pendingCall) bool {
		call = pc
		if pc.Asked {
			decisionErr = writeEvent(ctx, "permission_reply", "approved", in.ToolUseID, false, cfg)
		} else {
			decisionErr = writeEvent(ctx, "decision", "allow", in.ToolUseID, false, cfg)
		}
		return false
	})
	postErr := writeEventResult(ctx, "post", "executed", in.ToolUseID, failed, result, cfg)
	if decisionErr != nil || postErr != nil {
		_ = store.MarkExecuted(in.SessionID, call)
		return 0
	}
	// A later event for this call finds nothing and writes what it would write
	// for a decided call: a post record for a repeated PostToolUse, else none.
	_ = store.Drop(in.SessionID, call)
	return 0
}

func handleClaudePermissionRequest(in ToolInput, ctx claudeEventContext, cfg Config) int {
	store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir)
	if err != nil {
		return 0
	}
	closeStaleSessions(store, ctx, cfg)
	pc, findErr := store.FindOldestPending(in.SessionID, ctx.tool, ctx.argsDigest)
	if findErr != nil || pc == nil {
		return 0
	}
	_ = store.MarkAsked(in.SessionID, *pc)
	_ = writeEvent(ctx, "decision", "ask", pc.ToolUseID, false, cfg)
	return 0
}

func handleClaudePermissionDenied(in ToolInput, ctx claudeEventContext, cfg Config) int {
	store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir)
	if err != nil {
		return 0
	}
	closeStaleSessions(store, ctx, cfg)
	_ = store.Decide(in.SessionID, pendingWith(ctx.tool, ctx.argsDigest), func(pc pendingCall) bool {
		return writeEvent(ctx, "decision", "deny", pc.ToolUseID, false, cfg) == nil
	})
	return 0
}

func handleClaudeStop(in ToolInput, ctx claudeEventContext, cfg Config) int {
	store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir)
	if err != nil {
		return 0
	}
	closeStaleSessions(store, ctx, cfg)
	closeRemainingCalls(store, in.SessionID, ctx, cfg)
	return 0
}

func handleClaudeSessionEnd(in ToolInput, ctx claudeEventContext, cfg Config) int {
	store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir)
	if err != nil {
		return 0
	}
	closeStaleSessions(store, ctx, cfg)
	closeRemainingCalls(store, in.SessionID, ctx, cfg)
	_ = store.DeleteSession(in.SessionID)
	return 0
}

// closeStaleSessions closes and deletes all stale (older than 24 h) sessions,
// reusing closeRemainingCalls so the emit logic is identical to Stop/SessionEnd.
func closeStaleSessions(store *ClaudeDecisionStore, ctx claudeEventContext, cfg Config) {
	staleIDs, err := store.StaleSessionIDs(24 * time.Hour)
	if err != nil {
		return
	}
	for _, sid := range staleIDs {
		closeRemainingCalls(store, sid, ctx, cfg)
		_ = store.DeleteSession(sid)
	}
}

// markCallsLost is MarkLost for an event of this session; a session named by
// the fallback is not known.
func markCallsLost(sessionID, sessionSource string, cfg Config) {
	if sessionSource == pidFallbackSource {
		sessionID = ""
	}
	if store, err := OpenClaudeDecisionStore(cfg.RuntimeStateDir); err == nil {
		_ = store.MarkLost(sessionID)
	}
}

// closeRemainingCalls writes the decision of every open call. Claude Code
// sends no event for a call that a rule denied, so a call that was neither
// asked about nor run counts as denied, and one that was asked about and not
// run as rejected. A call that may have ended unseen gets "unknown" instead.
func closeRemainingCalls(store *ClaudeDecisionStore, sessionID string, ctx claudeEventContext, cfg Config) {
	undecided, err := store.UndecidedCalls(sessionID)
	if err != nil {
		return
	}
	for _, pc := range undecided {
		_ = store.Decide(sessionID, pc.sameCall, func(current pendingCall) bool {
			phase, reply := "decision", "deny"
			if current.Asked {
				phase, reply = "permission_reply", "denied"
			}
			if current.Lost {
				reply = "unknown"
			}
			return writeEvent(pendingCallContext(ctx, current), phase, reply, current.ToolUseID, false, cfg) == nil
		})
	}
}

// pendingCallContext describes a call closed by a later event (Stop,
// SessionEnd, or a stale-session sweep). That event carries no tool_name or
// tool_input of its own, so the tool, args digest, ciphertext, argv0 and
// resources come from the stored call.
func pendingCallContext(ctx claudeEventContext, pc pendingCall) claudeEventContext {
	ctx.tool = pc.ToolName
	ctx.argsDigest = pc.ArgsDigest
	ctx.digestKeyID = pc.DigestKeyID
	ctx.agentID, ctx.agentType = pc.AgentID, pc.AgentType
	ctx.argv0, ctx.resourcesTouched = pc.Argv0, pc.ResourcesTouched
	ctx.argsCiphertext, ctx.argsStatus = pc.ArgsCiphertext, pc.ArgsStatus
	ctx.recipientKeyIDs = pc.RecipientKeyIDs
	return ctx
}
