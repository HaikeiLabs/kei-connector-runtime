package pdp

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/pkg/policybundle"
)

// Status is a session subject's identity outcome (the session gate).
type Status string

const (
	StatusLinked         Status = policybundle.SubjectLinked
	StatusUnlinked       Status = policybundle.SubjectUnlinked
	StatusPending        Status = policybundle.SubjectPending
	StatusCrossWorkspace Status = policybundle.SubjectCrossWorkspace
	// StatusRevoked is set only by the runtime, never by Start.
	StatusRevoked Status = policybundle.SubjectRevoked
)

// Subject is the security principal of a worker session, established from
// runtime-verified identity and bundle state. SubjectKind is retained for
// typed audit attribution; empty preserves the legacy user interpretation.
// Enrollment is the private link returned only on a subject_unlinked denial.
// Token holds the CLI login token for cli sessions.
//
// Groups is what the session recorded, never what a decision uses: the
// groups a decision matches on are the ones the verified bundle holds for
// that principal (B-20).
type Subject struct {
	// AgentID is the trusted Kei agent selected for this session. It is set
	// only after the runtime validates the selector against its installation.
	AgentID string
	// SubjectKind is the typed security-principal kind recorded in audit.
	// Empty is the legacy user kind; principal sessions set service_principal.
	SubjectKind string
	UserID      string
	Email       string
	Source      string
	ExternalID  string
	Groups      []string
	Status      Status
	Enrollment  json.RawMessage
	Token       string
}

// DefaultSession is the empty session id. It is never stored or live.
const DefaultSession = ""

// SessionMaxAge is how long a named session lives before it must be
// revalidated. The session gate defines this window.
const SessionMaxAge = 8 * time.Hour

// Sessions holds worker sessions in memory only. Each session has an opaque
// named id (owner decision 2026-10-06: many agents in parallel on one machine).
// Nothing is persisted; a session ends with EndID, idle expiry, a revocation,
// or the process.
//
// Id sessions are independent: each has its own lock, and the registry is a
// sync.Map, so concurrent calls on different sessions never wait on each
// other. There is no session cap; the limit is the host.
const recycleShardCount = 64

type Sessions struct {
	recycleMu [recycleShardCount]sync.RWMutex // per-ID ordering for entry and marker lifecycle
	byID      sync.Map                        // id -> *idSession
	idleTTL   atomic.Int64
	now       func() time.Time
	onEnd     atomic.Pointer[func(id string)]
	onReuse   atomic.Pointer[func(id string)] // recycle (max age) only
	recycled  sync.Map                        // id -> struct{}; one-shot, consumed by the next caller for that id
}

type idSession struct {
	mu           sync.RWMutex
	sub          Subject
	provenance   sessionProvenance
	rootEvidence RootHumanSessionEvidence
	pinned       bool
	startedAt    int64        // unix nanoseconds, set at creation
	lastUsed     atomic.Int64 // unix nanoseconds
}

// sessionProvenance is immutable for one idSession generation. Unknown is the
// only provenance assigned by the existing public creation paths.
type sessionProvenance uint8

const (
	sessionProvenanceUnknown sessionProvenance = iota
	sessionProvenanceRootHuman
)

// RootHumanSessionEvidence is a minimized assertion from an explicitly
// injected trusted-human evidence boundary. It is not proof by itself: this
// package does not define or verify the boundary's authentication contract.
// Caller-provided source/external_id are deliberately absent.
type RootHumanSessionEvidence struct {
	HumanID        string
	WorkspaceID    string
	AgentID        string
	InstallationID string
}

// TrustedHumanSessionCandidate is the identity material passed to a future
// trusted boundary. Source, ExternalID, Token, Enrollment and Groups are
// intentionally excluded, so they cannot be presented as proof by this seam.
type TrustedHumanSessionCandidate struct {
	UserID      string
	AgentID     string
	SubjectKind string
	Status      Status
}

// TrustedHumanEvidenceResolver is an injection seam for a future trusted
// identity boundary. No production route installs a resolver, and this type
// does not define the boundary's authentication/security contract.
type TrustedHumanEvidenceResolver interface {
	ResolveTrustedHumanSession(candidate TrustedHumanSessionCandidate) (RootHumanSessionEvidence, bool)
}

// SessionProvenanceSnapshot is a data-minimized copy tied to one active
// session entry generation. Unknown snapshots never carry identity evidence.
type SessionProvenanceSnapshot struct {
	Known          bool
	HumanID        string
	WorkspaceID    string
	AgentID        string
	InstallationID string
}

// DefaultIdleTTL is how long an id session lives without use.
const DefaultIdleTTL = 30 * time.Minute

func NewSessions() *Sessions {
	s := &Sessions{now: time.Now}
	s.idleTTL.Store(int64(DefaultIdleTTL))
	return s
}

// SetNow replaces the time source (for tests). A nil fn panics on use.
func (s *Sessions) SetNow(fn func() time.Time) { s.now = fn }

// SetIdleTTL sets how long a session lives without use (> 0).
func (s *Sessions) SetIdleTTL(d time.Duration) {
	if d > 0 {
		s.idleTTL.Store(int64(d))
	}
}

// IdleTTL is the current idle lifetime of an id session.
func (s *Sessions) IdleTTL() time.Duration { return time.Duration(s.idleTTL.Load()) }

// OnEnd registers fn to run, once per session, when an id session ends for
// any reason (EndID, idle expiry, Sweep), so its owner can drop what it held
// for it. fn runs on the ending goroutine and must not block.
func (s *Sessions) OnEnd(fn func(id string)) { s.onEnd.Store(&fn) }

// OnRecycle registers fn to run when a session is ended because its max age
// was exceeded. The runtime uses this to emit a session_recycled lifecycle
// event. fn runs on the ending goroutine and must not block.
func (s *Sessions) OnRecycle(fn func(id string)) { s.onReuse.Store(&fn) }

func validSubject(sub Subject) (Subject, error) {
	switch sub.Status {
	case StatusLinked:
		if sub.UserID == "" {
			return Subject{}, errors.New("pdp: a linked session subject requires a user id")
		}
	case StatusUnlinked, StatusPending, StatusCrossWorkspace, StatusRevoked:
	default:
		return Subject{}, errors.New("pdp: session status must be linked, unlinked, pending, cross_workspace or revoked")
	}
	if sub.Status != StatusUnlinked {
		sub.Enrollment = nil
	}
	sub.Enrollment = append(json.RawMessage(nil), sub.Enrollment...)
	sub.Groups = append([]string(nil), sub.Groups...)
	return sub, nil
}

func copySubject(sub Subject) Subject {
	sub.Enrollment = append(json.RawMessage(nil), sub.Enrollment...)
	sub.Groups = append([]string(nil), sub.Groups...)
	return sub
}

// Start rejects the removed legacy default session. Callers must use Create.
func (s *Sessions) Start(sub Subject) error {
	if _, err := validSubject(sub); err != nil {
		return err
	}
	return errors.New("pdp: default sessions are no longer supported; use Create")
}

// End is retained for compatibility and does nothing because no default
// session can be stored. Named sessions end with EndID.
func (s *Sessions) End() {}

// Current is retained for compatibility and always reports no default
// session.
func (s *Sessions) Current() (Subject, bool) { return Subject{}, false }

// Create starts a new session for sub and returns its id: "ks_" and 32
// random bytes, base64url. Sessions created this way are independent of each
// other and of the default session.
func (s *Sessions) Create(sub Subject) (string, error) { return s.create(sub, false) }

// CreatePinned creates a named session that does not expire from idleness.
// It is intended for daemon-owned identities that are explicitly ended when
// their authoritative source changes.
func (s *Sessions) CreatePinned(sub Subject) (string, error) { return s.create(sub, true) }

func (s *Sessions) create(sub Subject, pinned bool) (string, error) {
	return s.createWithEvidence(sub, pinned, nil)
}

// createWithEvidence is deliberately private and currently has no production
// caller. A successful resolver assertion is captured once and stored on the
// new entry, never looked up later by session ID or mutable subject fields.
func (s *Sessions) createWithEvidence(sub Subject, pinned bool, resolver TrustedHumanEvidenceResolver) (string, error) {
	sub, err := validSubject(sub)
	if err != nil {
		return "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	now := s.now()
	id := "ks_" + base64.RawURLEncoding.EncodeToString(b)
	e := &idSession{sub: sub, pinned: pinned, startedAt: now.UnixNano()}
	if resolver != nil && eligibleForRootHumanEvidence(sub, pinned) {
		candidate := TrustedHumanSessionCandidate{UserID: sub.UserID, AgentID: sub.AgentID, SubjectKind: sub.SubjectKind, Status: sub.Status}
		if evidence, ok := resolver.ResolveTrustedHumanSession(candidate); ok &&
			evidence.HumanID == sub.UserID && evidence.AgentID == sub.AgentID &&
			evidence.WorkspaceID != "" && evidence.InstallationID != "" {
			e.provenance = sessionProvenanceRootHuman
			e.rootEvidence = evidence
		}
	}
	e.lastUsed.Store(now.UnixNano())
	s.insert(id, e)
	return id, nil
}

// eligibleForRootHumanEvidence is a local fail-closed shape check, not proof of
// identity. Nonempty source/external_id are shape gates for linked identities;
// they do not establish identity or evidence and are not passed to the
// resolver. Owner and CLI categories are excluded, and pinned sessions (the
// owner-session lifecycle) are always Unknown.
func eligibleForRootHumanEvidence(sub Subject, pinned bool) bool {
	if pinned || sub.Status != StatusLinked || sub.UserID == "" || sub.AgentID == "" || sub.SubjectKind == "service_principal" {
		return false
	}
	if sub.SubjectKind != "" && sub.SubjectKind != "user" {
		return false
	}
	return sub.Source != "" && sub.Source != "cli" && sub.Source != "installation_owner" && sub.ExternalID != ""
}

// recycleShard selects the lifecycle lock shared by all operations for id.
// FNV-1a is stable, allocation-free, and collisions only reduce concurrency.
func recycleShard(id string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(id); i++ {
		h = (h ^ uint32(id[i])) * 16777619
	}
	return h % recycleShardCount
}

// insert installs a session generation and clears any marker left by the
// previous generation of the same id. Lock order is shard lock before e.mu;
// code must never acquire a shard lock while holding an entry lock.
func (s *Sessions) insert(id string, e *idSession) {
	mu := &s.recycleMu[recycleShard(id)]
	mu.Lock()
	defer mu.Unlock()
	s.recycled.LoadAndDelete(id)
	s.byID.Store(id, e)
}

// Get returns a copy of the subject of session id and marks the session used.
// An empty, unknown, ended or idle-expired id is not found; an expired one
// ends here.
func (s *Sessions) Get(id string) (Subject, bool) {
	e, ok := s.live(id)
	if !ok {
		return Subject{}, false
	}
	e.lastUsed.Store(s.now().UnixNano())
	e.mu.RLock()
	defer e.mu.RUnlock()
	return copySubject(e.sub), true
}

// selectSnapshot returns a detached copy only when this exact session entry is
// active at the selection linearization point. The per-ID lifecycle lock
// orders selection against EndID, replacement, and expiry; the entry lock
// orders it against in-place revocation. The bool reports active lifecycle
// only, not human eligibility, authentication, policy, or provenance. The
// returned snapshot omits Token and Enrollment. Its explicit field list is a
// data-minimization boundary, not an approved final typed contract. Lifecycle
// hooks always run after both locks are released.
func (s *Sessions) selectSnapshot(id string) (Subject, bool) {
	if id == DefaultSession {
		return Subject{}, false
	}

	lifecycle := &s.recycleMu[recycleShard(id)]
	lifecycle.Lock()
	v, ok := s.byID.Load(id)
	if !ok {
		lifecycle.Unlock()
		return Subject{}, false
	}
	e := v.(*idSession)
	e.mu.Lock()
	now := s.now()
	maxAgeExpired := s.maxAgeExpired(e, now)
	idleExpired := !maxAgeExpired && s.expired(e, now)
	if maxAgeExpired || idleExpired {
		ended := s.byID.CompareAndDelete(id, e)
		if ended && maxAgeExpired {
			s.recycled.Store(id, struct{}{})
		}
		e.mu.Unlock()
		lifecycle.Unlock()
		if ended {
			s.callOnEnd(id)
			if maxAgeExpired {
				if fn := s.onReuse.Load(); fn != nil {
					(*fn)(id)
				}
			}
		}
		return Subject{}, false
	}
	if e.sub.Status == StatusRevoked {
		e.mu.Unlock()
		lifecycle.Unlock()
		return Subject{}, false
	}
	e.lastUsed.Store(now.UnixNano())
	snapshot := Subject{
		AgentID:     e.sub.AgentID,
		SubjectKind: e.sub.SubjectKind,
		UserID:      e.sub.UserID,
		Email:       e.sub.Email,
		Source:      e.sub.Source,
		ExternalID:  e.sub.ExternalID,
		Groups:      append([]string(nil), e.sub.Groups...),
		Status:      e.sub.Status,
	}
	e.mu.Unlock()
	lifecycle.Unlock()
	return snapshot, true
}

// selectProvenanceSnapshot selects lifecycle and provenance atomically for the
// same exact entry generation. It returns ok=false for both absent and active
// Unknown sessions, so callers cannot mistake ordinary session existence for
// provenance. End/recycle/replacement cannot reuse another generation's proof.
func (s *Sessions) selectProvenanceSnapshot(id string) (SessionProvenanceSnapshot, bool) {
	if id == DefaultSession {
		return SessionProvenanceSnapshot{}, false
	}
	lifecycle := &s.recycleMu[recycleShard(id)]
	lifecycle.Lock()
	v, ok := s.byID.Load(id)
	if !ok {
		lifecycle.Unlock()
		return SessionProvenanceSnapshot{}, false
	}
	e := v.(*idSession)
	e.mu.Lock()
	now := s.now()
	maxAgeExpired := s.maxAgeExpired(e, now)
	idleExpired := !maxAgeExpired && s.expired(e, now)
	if maxAgeExpired || idleExpired || e.sub.Status == StatusRevoked {
		ended := false
		if maxAgeExpired || idleExpired {
			ended = s.byID.CompareAndDelete(id, e)
			if ended && maxAgeExpired {
				s.recycled.Store(id, struct{}{})
			}
		}
		e.mu.Unlock()
		lifecycle.Unlock()
		if ended {
			s.callOnEnd(id)
			if maxAgeExpired {
				if fn := s.onReuse.Load(); fn != nil {
					(*fn)(id)
				}
			}
		}
		return SessionProvenanceSnapshot{}, false
	}
	if e.provenance != sessionProvenanceRootHuman {
		e.mu.Unlock()
		lifecycle.Unlock()
		return SessionProvenanceSnapshot{}, false
	}
	e.lastUsed.Store(now.UnixNano())
	snapshot := SessionProvenanceSnapshot{Known: true, HumanID: e.rootEvidence.HumanID, WorkspaceID: e.rootEvidence.WorkspaceID, AgentID: e.rootEvidence.AgentID, InstallationID: e.rootEvidence.InstallationID}
	e.mu.Unlock()
	lifecycle.Unlock()
	return snapshot, true
}

func (s *Sessions) getWithReason(id string) (Subject, bool, ReasonCode) {
	e, reason := s.sessionWithReason(id)
	if e == nil {
		return Subject{}, false, reason
	}
	e.lastUsed.Store(s.now().UnixNano())
	e.mu.RLock()
	defer e.mu.RUnlock()
	return copySubject(e.sub), true, ""
}

func (s *Sessions) sessionWithReason(id string) (*idSession, ReasonCode) {
	if s.ConsumeRecycled(id) {
		return nil, ReasonSessionRevalidationRequired
	}
	e, ok := s.live(id)
	if !ok {
		// live may just have recycled the session.
		if s.ConsumeRecycled(id) {
			return nil, ReasonSessionRevalidationRequired
		}
		return nil, ReasonSessionNotFound
	}
	return e, ""
}

// Exists reports whether session id is live, without marking it used.
func (s *Sessions) Exists(id string) bool {
	_, ok := s.live(id)
	return ok
}

func (s *Sessions) live(id string) (*idSession, bool) {
	v, ok := s.byID.Load(id)
	if !ok {
		return nil, false
	}
	e := v.(*idSession)
	now := s.now()
	if s.maxAgeExpired(e, now) {
		s.recycle(id, e)
		return nil, false
	}
	if s.expired(e, now) {
		s.endID(id, e)
		return nil, false
	}
	return e, true
}

func (s *Sessions) expired(e *idSession, now time.Time) bool {
	return !e.pinned && now.Sub(time.Unix(0, e.lastUsed.Load())) >= s.IdleTTL()
}

func (s *Sessions) maxAgeExpired(e *idSession, now time.Time) bool {
	return !e.pinned && now.Sub(time.Unix(0, e.startedAt)) >= SessionMaxAge
}

// EndID ends session id and reports whether it was live.
func (s *Sessions) EndID(id string) bool {
	v, ok := s.byID.Load(id)
	if !ok {
		return false
	}
	return s.endID(id, v.(*idSession))
}

// endID removes e if it is still the session stored under id, and runs the
// end hook once.
func (s *Sessions) endID(id string, e *idSession) bool {
	mu := &s.recycleMu[recycleShard(id)]
	mu.Lock()
	e.mu.Lock()
	ended := s.byID.CompareAndDelete(id, e)
	e.mu.Unlock()
	mu.Unlock()
	if ended {
		s.callOnEnd(id)
	}
	return ended
}

// recycle atomically removes the exact expired generation and publishes its
// one-shot marker. Losing a race to EndID or replacement has no marker or
// callbacks. Hooks run after both lifecycle locks are released.
func (s *Sessions) recycle(id string, e *idSession) bool {
	mu := &s.recycleMu[recycleShard(id)]
	mu.Lock()
	e.mu.Lock()
	recycled := s.byID.CompareAndDelete(id, e)
	if recycled {
		s.recycled.Store(id, struct{}{})
	}
	e.mu.Unlock()
	mu.Unlock()
	if recycled {
		s.callOnEnd(id)
		if fn := s.onReuse.Load(); fn != nil {
			(*fn)(id)
		}
	}
	return recycled
}

func (s *Sessions) callOnEnd(id string) {
	if fn := s.onEnd.Load(); fn != nil {
		(*fn)(id)
	}
}

// ConsumeRecycled reports whether id was recently recycled (max-age exceeded)
// and removes its marker. The marker is one-shot per id: the first caller for
// that id consumes it; later callers see session_not_found. Re-inserting the
// same id clears the prior generation's marker.
//
// The read-lock miss is safe because all marker publication and clearing, and
// every same-ID lifecycle mutation, holds this shard's write lock. After a
// positive read, the lock is released before upgrading. If marker A is cleared
// and marker B is published in that gap, the upgrade consumes B iff B is the
// marker currently present. That is valid only for ID-level next-caller marker
// semantics; it would not preserve a generation-specific observation of A.
func (s *Sessions) ConsumeRecycled(id string) bool {
	mu := &s.recycleMu[recycleShard(id)]
	mu.RLock()
	_, loaded := s.recycled.Load(id)
	mu.RUnlock()
	if !loaded {
		return false
	}

	mu.Lock()
	defer mu.Unlock()
	_, loaded = s.recycled.LoadAndDelete(id)
	return loaded
}

// Sweep ends every id session idle past the TTL and returns their ids.
func (s *Sessions) Sweep() []string {
	now := s.now()
	var ended []string
	s.byID.Range(func(k, v any) bool {
		if e := v.(*idSession); s.expired(e, now) && s.endID(k.(string), e) {
			ended = append(ended, k.(string))
		}
		return true
	})
	return ended
}

// Len is the number of live id sessions (not counting the default session).
func (s *Sessions) Len() int {
	n := 0
	s.byID.Range(func(_, _ any) bool { n++; return true })
	return n
}

// revokeIf revokes every session whose subject matches: the identity is kept
// only so later calls deny subject_revoked until the session ends. It returns
// the revoked session ids.
func (s *Sessions) revokeIf(match func(Subject) bool) []string {
	var revoked []string
	s.byID.Range(func(k, v any) bool {
		e := v.(*idSession)
		e.mu.Lock()
		if match(e.sub) {
			e.sub = Subject{SubjectKind: e.sub.SubjectKind, UserID: e.sub.UserID, Status: StatusRevoked}
			e.provenance = sessionProvenanceUnknown
			e.rootEvidence = RootHumanSessionEvidence{}
			revoked = append(revoked, k.(string))
		}
		e.mu.Unlock()
		return true
	})
	return revoked
}

// revoke revokes every session.
func (s *Sessions) revoke() []string {
	return s.revokeIf(func(Subject) bool { return true })
}

// RevokeAll revokes every session (installation revoked) and returns their
// ids.
func (s *Sessions) RevokeAll() []string { return s.revoke() }

// RevokeIf revokes the named sessions for which pred returns true and returns
// their ids, so a caller that needs runtime state the bundle does not carry
// (such as a login token) can end sessions on its own schedule.
func (s *Sessions) RevokeIf(pred func(Subject) bool) []string { return s.revokeIf(pred) }
