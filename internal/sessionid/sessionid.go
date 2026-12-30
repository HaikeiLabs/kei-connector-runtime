// Package sessionid is the single writer of trace_session_id in the kei-proxy
// daemon (the trace session's id-through-line).
//
// Hooks never mint IDs: they spool the harness's native session ID, and the
// daemon resolves it here, on the socket path and in the collector. A
// Resolver maps two kinds of key to one UUIDv7 trace session ID:
//
//   - the harness key (harness_kind, harness_session_id), which decides
//     whenever it is present;
//   - the ks key, sha256 of the kei-proxy session token (KEI_SESSION_ID). The
//     raw ks_ token is never stored, in memory or on disk.
package sessionid

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
)

// Session sources, reported as session_source.
const (
	// SourceHarness: the harness supplied its native session ID.
	SourceHarness = "harness"
	// SourceKS: an SDK or custom session known only by its ks_ token.
	SourceKS = "ks"
	// SourcePIDFallback: the hook had no native session ID and used the
	// parent process ID. Such a session cannot be resumed, so it is never
	// persisted.
	SourcePIDFallback = "pid_fallback"
	// SourceParent: a trace session known only by its ID — the parent
	// session a spawned harness's records join. It was minted elsewhere, so
	// the Resolver holds no key for it and nothing can resolve to it by
	// mistake; it is persisted so a restart keeps the runs.
	SourceParent = "parent"
)

// kindCustom is the harness kind reported for ks-only sessions:
// no new harness kind is added for SDK sessions.
const kindCustom = "custom"

// ErrNoSessionKey is returned when a Request carries neither a usable harness
// key (kind and native ID) nor a ks_ token.
var ErrNoSessionKey = errors.New("sessionid: request has no harness session id and no ks token")

// Request names a session the way a hook record or socket caller sees it.
type Request struct {
	// HarnessKind is the kind from the hook command line (claude, codex, ...).
	HarnessKind string
	// HarnessSessionID is the harness's native session ID, or the parent pid
	// when PIDFallback is set. Empty for SDK sessions.
	HarnessSessionID string
	// KSToken is the raw ks_ token. It is hashed before use and never stored.
	KSToken string
	// PIDFallback marks HarnessSessionID as a parent pid, not a native ID.
	PIDFallback bool
}

// Session is a resolved trace session.
type Session struct {
	TraceSessionID uuid.UUID
	// Kind and HarnessSessionID form the catalog's runtime_sessions key. A
	// ks-only session reports kind "custom" and "ks:" + hex(sha256(token)[:16]).
	Kind             string
	HarnessSessionID string
	// Source is one of SourceHarness, SourceKS, SourcePIDFallback or
	// SourceParent.
	Source string
}

// RootRun is the run key of a session's root agent run. A subagent run's key
// is the harness's native subagent ID.
const RootRun = "root"

// ErrUnknownSession is returned by RunID for a trace session the Resolver
// does not hold (never resolved, or expired).
var ErrUnknownSession = errors.New("sessionid: unknown trace session")

// ErrNoRunKey is returned by RunID for an empty run key.
var ErrNoRunKey = errors.New("sessionid: empty run key")

// Resolver mints and remembers trace session IDs and agent run IDs. It is
// safe for concurrent use. Use New for an in-memory resolver and Open for one
// persisted in the runtime state directory.
type Resolver struct {
	mu       sync.Mutex
	now      func() time.Time
	ttl      time.Duration // 0: entries never expire
	path     string        // "": in memory only
	sessions map[uuid.UUID]*entry
	harness  map[harnessKey]uuid.UUID
	ks       map[ksKey]uuid.UUID
	seq      uint64 // snapshots taken, guarded by mu
	uses     uint64 // uses counted, guarded by mu

	// takeMu lets one caller at a time take a mark away (see mintState). Take
	// it before mu and writeMu.
	takeMu sync.Mutex

	// writeMu serializes file writes, which run outside mu so a write never
	// blocks Resolve. written is the seq of the last snapshot written.
	writeMu sync.Mutex
	written uint64
	write   func(path string, data []byte) error
	trimmed Trim // set by Open

	// The background writer (persisted resolvers only): wake is signalled,
	// without blocking, on every change; a pending signal absorbs the rest,
	// so bursts coalesce into one write of the latest snapshot.
	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
	closeErr  error

	errMu    sync.Mutex
	writeErr error // result of the last write, background or Save
}

type harnessKey struct{ kind, native string }

// ksKey is sha256 of a ks_ token.
type ksKey [sha256.Size]byte

type entry struct {
	session  Session
	lastUsed time.Time
	used     uint64               // order of last use; unlike lastUsed, safe when the clock is set back
	runs     map[string]uuid.UUID // run_key -> agent_run_id
	// harnessKeyed is true once a harness key points here. The session then
	// keeps its ks key. Source alone does not say so: a pid session merged
	// into an SDK session leaves it SourceKS, so that it stays persisted.
	harnessKeyed bool
	minted       mintState
	// taker is the harness session that takes over this one (mintTaking).
	taker harnessKey
}

// mintState says whether a harness session may take over an SDK session's
// trace session ID. It may only if this Resolver minted the ID and no answer
// from the catalog has named it: any other ID can belong to a harness session
// of another state directory, or to one this Resolver has forgotten.
type mintState uint8

const (
	// notMinted: the ID came from the catalog or from another session, or
	// where it came from is not known. It is never taken over.
	notMinted mintState = iota
	// mintedHere is saved in the file, so that a restart keeps it.
	mintedHere
	// mintTaking: the file is being saved with the session as taker's.
	mintTaking
	// mintUnsaved: the mark is gone, but the file could not be written and may
	// still have it. The ID is not taken over, and an answer that names it
	// waits until the file is written.
	mintUnsaved
)

// New returns an empty in-memory Resolver: nothing is persisted and entries
// never expire. Use Open in the daemon.
func New() *Resolver {
	return &Resolver{
		now:      time.Now,
		sessions: make(map[uuid.UUID]*entry),
		harness:  make(map[harnessKey]uuid.UUID),
		ks:       make(map[ksKey]uuid.UUID),
	}
}

// Resolve returns the trace session for req, minting a UUIDv7 the first time
// its key is seen.
//
// Without a harness session ID, the ks key decides. With one, the harness key
// decides. If the harness key is new, but its ks key names an SDK session (one
// with no harness key), the harness session takes over that session: it keeps
// the trace session ID the SDK was given. It does so only if this Resolver
// minted the ID and the catalog has not named it in an answer (see mintState).
// An ID from anywhere else can already belong to another harness session, so
// the new one gets an ID of its own.
//
// The ks key is pointed at a harness session only if it is unmapped or maps to
// a session with no harness key, so two harness sessions that share one ks_
// token stay two sessions. A session known by its parent pid takes nothing
// over.
//
// When a key is added, a persisted Resolver signals its background writer
// and returns without waiting for file I/O; see Err for write failures. A
// takeover is the exception: it happens at most once for an SDK session, and
// waits until the file has it. If that write fails, the harness session gets an
// ID of its own.
func (r *Resolver) Resolve(req Request) (Session, error) {
	s, changed, err := r.resolve(req)
	if errors.Is(err, errTakeOver) {
		s, changed, err = r.takeOver(req)
	}
	if changed {
		r.signal()
	}
	return s, err
}

// errTakeOver is resolve's answer when req can take over an SDK session. The
// file has to be written first, which resolve cannot do because it holds mu.
var errTakeOver = errors.New("sessionid: an SDK session can be taken over")

// takeOver makes the SDK session of req's token the harness session req names:
// first in the file, and then in memory. So the ID is never used before a
// restart is sure to keep it with this harness session. If the file cannot be
// written, the harness session gets an ID of its own.
func (r *Resolver) takeOver(req Request) (Session, bool, error) {
	r.takeMu.Lock()
	defer r.takeMu.Unlock()
	s, changed, err := r.resolve(req)
	if !errors.Is(err, errTakeOver) {
		return s, changed, err // another caller was first
	}
	hk := harnessKey{kind: req.HarnessKind, native: req.HarnessSessionID}
	kk := ksKey(sha256.Sum256([]byte(req.KSToken)))
	r.mu.Lock()
	e := r.sessions[r.ks[kk]]
	if e == nil || e.minted != mintedHere {
		r.mu.Unlock()
		return r.resolve(req)
	}
	e.minted, e.taker = mintTaking, hk
	r.touch(e, r.now())
	r.mu.Unlock()

	saveErr := r.Save()

	r.mu.Lock()
	if saveErr != nil {
		e.minted = mintUnsaved
	} else {
		e.minted = notMinted
		e.session = e.takenOver()
		e.harnessKeyed = true
		if r.sessions[e.session.TraceSessionID] == e {
			r.harness[hk] = e.session.TraceSessionID
		}
	}
	r.mu.Unlock()
	return r.resolve(req)
}

// takenOver is e's session as its taker's.
func (e *entry) takenOver() Session {
	return Session{
		TraceSessionID: e.session.TraceSessionID, Kind: e.taker.kind,
		HarnessSessionID: e.taker.native, Source: SourceHarness,
	}
}

// releaseForAnswer takes the marks of the sessions that an answer names off the
// file. If it reports false, the answer must not be used: after a restart the
// file would offer an ID, and a root run, that another session has by then. The
// catalog gives the same answer to the next record.
func (r *Resolver) releaseForAnswer(submitted, canonical uuid.UUID) bool {
	r.mu.Lock()
	from := r.sessions[submitted]
	marked := from != nil && (from.minted != notMinted || r.sessions[canonical].isMarked())
	r.mu.Unlock()
	if !marked {
		return true
	}
	r.takeMu.Lock()
	defer r.takeMu.Unlock()
	r.mu.Lock()
	entries := []*entry{r.sessions[submitted], r.sessions[canonical]}
	marked = false
	for _, e := range entries {
		if e.isMarked() {
			e.minted, marked = mintUnsaved, true
		}
	}
	r.mu.Unlock()
	if !marked {
		return true // a harness session took it over meanwhile
	}
	if r.Save() != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range entries {
		if e != nil {
			e.minted = notMinted
		}
	}
	return true
}

// isMarked reports whether the file has, or may have, e as minted here.
func (e *entry) isMarked() bool { return e != nil && e.minted != notMinted }

// resolve does the map work of Resolve and reports whether a key was added
// that must be persisted.
func (r *Resolver) resolve(req Request) (s Session, changed bool, err error) {
	hasHarness := req.HarnessSessionID != ""
	if hasHarness && req.HarnessKind == "" || !hasHarness && req.KSToken == "" {
		return Session{}, false, ErrNoSessionKey
	}
	var kk ksKey
	if req.KSToken != "" {
		kk = sha256.Sum256([]byte(req.KSToken))
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()

	if !hasHarness {
		if e := r.live(r.ks[kk], now); e != nil {
			r.touch(e, now)
			return e.session, false, nil
		}
		e := r.mint(Session{Kind: kindCustom, HarnessSessionID: ksRef(kk), Source: SourceKS}, now)
		e.minted = mintedHere
		r.ks[kk] = e.session.TraceSessionID
		return e.session, true, nil
	}

	hk := harnessKey{kind: req.HarnessKind, native: req.HarnessSessionID}
	e := r.live(r.harness[hk], now)
	if e == nil && req.KSToken != "" && !req.PIDFallback {
		// The token can name a session that GET /v1/session minted for an SDK
		// caller before the first harness record was stamped. A second ID
		// would leave a harness the SDK spawned from the first one alone.
		if cur := r.live(r.ks[kk], now); cur != nil && !cur.harnessKeyed && (cur.minted == mintedHere || cur.minted == mintTaking) {
			return Session{}, false, errTakeOver
		}
	}
	if e == nil {
		changed = !req.PIDFallback
		source := SourceHarness
		if req.PIDFallback {
			source = SourcePIDFallback
		}
		e = r.mint(Session{Kind: req.HarnessKind, HarnessSessionID: req.HarnessSessionID, Source: source}, now)
		e.harnessKeyed = true
		r.harness[hk] = e.session.TraceSessionID
	}
	r.touch(e, now)
	if req.KSToken != "" {
		if cur := r.live(r.ks[kk], now); cur == nil || !cur.harnessKeyed {
			if r.ks[kk] != e.session.TraceSessionID {
				r.ks[kk] = e.session.TraceSessionID
				changed = true
			}
		}
	}
	return e.session, changed, nil
}

// RunID returns the agent run ID for (traceSessionID, runKey), minting a
// UUIDv7 the first time the pair is seen. runKey is RootRun or the harness's
// native subagent ID. The run lives as long as its session.
func (r *Resolver) RunID(traceSessionID uuid.UUID, runKey string) (uuid.UUID, error) {
	if runKey == "" {
		return uuid.Nil, ErrNoRunKey
	}
	id, changed, err := r.runID(traceSessionID, runKey)
	if changed {
		r.signal()
	}
	return id, err
}

func (r *Resolver) runID(traceSessionID uuid.UUID, runKey string) (uuid.UUID, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	e := r.live(traceSessionID, now)
	if e == nil {
		return uuid.Nil, false, ErrUnknownSession
	}
	r.touch(e, now)
	if id, ok := e.runs[runKey]; ok {
		return id, false, nil
	}
	if e.runs == nil {
		e.runs = make(map[string]uuid.UUID)
	}
	id := newV7()
	e.runs[runKey] = id
	return id, e.session.Source != SourcePIDFallback, nil
}

// SpawnedRunID returns the agent run ID for runKey in the parent trace
// session's map, minting a UUIDv7 the first time the pair is seen. It is
// RunID for a spawned harness's records, which join their parent's trace
// session instead of one of their own.
//
// When the Resolver does not hold the parent session (never resolved in this
// process, or expired), a bare entry is minted for the ID alone: SourceParent,
// no harness or ks key, persisted like every other session and subject to the
// same TTL and limit. The Resolver never re-mints a known parent ID.
func (r *Resolver) SpawnedRunID(parentTraceSession uuid.UUID, runKey string) (uuid.UUID, error) {
	if runKey == "" {
		return uuid.Nil, ErrNoRunKey
	}
	if parentTraceSession == uuid.Nil {
		return uuid.Nil, ErrUnknownSession
	}
	id, changed, err := r.spawnedRunID(parentTraceSession, runKey)
	if changed {
		r.signal()
	}
	return id, err
}

func (r *Resolver) spawnedRunID(parentTraceSession uuid.UUID, runKey string) (uuid.UUID, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	e := r.live(parentTraceSession, now)
	changed := false
	if e == nil {
		e = &entry{session: Session{TraceSessionID: parentTraceSession, Source: SourceParent}}
		r.touch(e, now)
		r.sessions[parentTraceSession] = e
		changed = true
	}
	r.touch(e, now)
	if id, ok := e.runs[runKey]; ok {
		return id, false, nil
	}
	if e.runs == nil {
		e.runs = make(map[string]uuid.UUID)
	}
	id := newV7()
	e.runs[runKey] = id
	return id, changed || e.session.Source != SourcePIDFallback, nil
}

// Lookup returns the trace session for req without minting one. It is the
// read-only view of Resolve's key selection in its hit cases: a harness key
// decides when present, the ks key otherwise. An unknown or expired key is a
// miss. Lookup never writes, never refreshes lastUsed and never cross-links
// keys: diagnostics paths must read the session map, never become writers.
func (r *Resolver) Lookup(req Request) (Session, bool) {
	hasHarness := req.HarnessSessionID != ""
	if hasHarness && req.HarnessKind == "" || !hasHarness && req.KSToken == "" {
		return Session{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if !hasHarness {
		if e := r.live(r.ks[sha256.Sum256([]byte(req.KSToken))], now); e != nil {
			return e.session, true
		}
		return Session{}, false
	}
	if e := r.live(r.harness[harnessKey{kind: req.HarnessKind, native: req.HarnessSessionID}], now); e != nil {
		return e.session, true
	}
	return Session{}, false
}

// LookupRun returns the recorded agent run ID for (traceSessionID, runKey)
// without minting one. An unknown session, an unknown run or an empty run
// key is a miss. The session entry is not refreshed.
func (r *Resolver) LookupRun(traceSessionID uuid.UUID, runKey string) (uuid.UUID, bool) {
	if runKey == "" || traceSessionID == uuid.Nil {
		return uuid.Nil, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	e := r.live(traceSessionID, r.now())
	if e == nil {
		return uuid.Nil, false
	}
	id, ok := e.runs[runKey]
	return id, ok
}

// live returns the entry for id if it exists and has not expired.
func (r *Resolver) live(id uuid.UUID, now time.Time) *entry {
	e, ok := r.sessions[id]
	if !ok || r.expired(e, now) {
		return nil
	}
	return e
}

func (r *Resolver) expired(e *entry, now time.Time) bool {
	return r.ttl > 0 && now.Sub(e.lastUsed) > r.ttl
}

// touch records a use of e. r.mu must be held.
func (r *Resolver) touch(e *entry, now time.Time) {
	r.uses++
	e.lastUsed, e.used = now, r.uses
}

func (r *Resolver) mint(s Session, now time.Time) *entry {
	s.TraceSessionID = newV7()
	e := &entry{session: s}
	r.touch(e, now)
	r.sessions[s.TraceSessionID] = e
	return e
}

func newV7() uuid.UUID {
	id, err := uuid.NewV7()
	if err != nil {
		// uuid.NewV7 fails only when the system entropy source is broken;
		// there is no meaningful way to keep tracing without an ID, so fail
		// loudly, the same way uuid.New does.
		panic("sessionid: uuid.NewV7: " + err.Error())
	}
	return id
}

// KSRef is the catalog-safe reference to a ks_ token: "ks:" and the first 16
// bytes of its sha256, hex. It is the harness_session_id of a ks-only
// session and the session_ref on flushed records. The raw token never leaves
// the runtime.
func KSRef(token string) string {
	sum := sha256.Sum256([]byte(token))
	return ksRef(sum)
}

func ksRef(k ksKey) string { return "ks:" + hex.EncodeToString(k[:16]) }

// AdoptSession replaces the trace session submitted with canonical, the ID
// the catalog kept for the same conversation (first wins), for
// example after the state file was lost. Every key that resolved to submitted
// resolves to canonical afterwards, and the session's runs move with it. If
// canonical is already in the map, the two entries merge: canonical's runs
// win, runs it lacks are kept, and a harness session merged into one that has
// no native harness ID makes it that harness session. An SDK session that could
// still be taken over (see mintState) first loses its mark in the file, which
// waits for one write; if that fails, nothing changes. It reports whether
// anything changed.
func (r *Resolver) AdoptSession(submitted, canonical uuid.UUID) bool {
	if submitted == canonical || canonical == uuid.Nil {
		return false
	}
	return r.releaseForAnswer(submitted, canonical) && r.signalIf(r.adoptSession(submitted, canonical, false))
}

// AdoptSDKSession is AdoptSession for an answer to a record that names no
// harness session. Such an answer is about the SDK session only, but a
// harness session that holds its token submits the same ID. A session that a
// harness key points to is therefore left as it is, with its token and runs:
// it follows the answers to its own records.
func (r *Resolver) AdoptSDKSession(submitted, canonical uuid.UUID) bool {
	if submitted == canonical || canonical == uuid.Nil {
		return false
	}
	return r.releaseForAnswer(submitted, canonical) && r.signalIf(r.adoptSession(submitted, canonical, true))
}

// signalIf signals the background writer if changed, and returns changed.
func (r *Resolver) signalIf(changed bool) bool {
	if changed {
		r.signal()
	}
	return changed
}

func (r *Resolver) adoptSession(submitted, canonical uuid.UUID, sdkOnly bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	e, ok := r.sessions[submitted]
	if !ok || sdkOnly && e.harnessKeyed {
		return false
	}
	// The catalog has named canonical, so it can be another session's by now,
	// also when it was minted here.
	e.minted = notMinted
	delete(r.sessions, submitted)
	if into, ok := r.sessions[canonical]; ok {
		for k, v := range e.runs {
			if _, has := into.runs[k]; !has {
				if into.runs == nil {
					into.runs = make(map[string]uuid.UUID, len(e.runs))
				}
				into.runs[k] = v
			}
		}
		if e.lastUsed.After(into.lastUsed) {
			into.lastUsed = e.lastUsed
		}
		into.used = max(into.used, e.used)
		into.harnessKeyed = into.harnessKeyed || e.harnessKeyed
		into.minted = notMinted
		if e.session.Source == SourceHarness && into.session.Source != SourceHarness {
			into.session = e.session
			into.session.TraceSessionID = canonical
		}
	} else {
		e.session.TraceSessionID = canonical
		r.sessions[canonical] = e
	}
	for k, id := range r.harness {
		if id == submitted {
			r.harness[k] = canonical
		}
	}
	for k, id := range r.ks {
		if id == submitted {
			r.ks[k] = canonical
		}
	}
	return true
}

// AdoptRun replaces the agent run submitted with canonical, the run the
// catalog kept for the same (trace session, run key). It reports whether
// anything changed.
func (r *Resolver) AdoptRun(submitted, canonical uuid.UUID) bool {
	if submitted == canonical || canonical == uuid.Nil {
		return false
	}
	return r.signalIf(r.adoptRun(submitted, canonical, false))
}

// AdoptSDKRun is AdoptRun for an answer to a record that names no harness
// session. Like AdoptSDKSession, it leaves a harness session's runs alone.
func (r *Resolver) AdoptSDKRun(submitted, canonical uuid.UUID) bool {
	if submitted == canonical || canonical == uuid.Nil {
		return false
	}
	return r.signalIf(r.adoptRun(submitted, canonical, true))
}

func (r *Resolver) adoptRun(submitted, canonical uuid.UUID, sdkOnly bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, e := range r.sessions {
		if sdkOnly && e.harnessKeyed {
			continue
		}
		for k, id := range e.runs {
			if id == submitted {
				e.runs[k] = canonical
				changed = true
			}
		}
	}
	return changed
}
