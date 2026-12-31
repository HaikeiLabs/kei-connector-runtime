package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
)

const (
	canonicalRegistryMaxIDs   = 50_000
	canonicalRegistryMaxBytes = 16 << 20
)

// CanonicalSessionRegistry records sessions acknowledged by a successful
// audit:flush. Unacknowledged sessions are not eligible for transcript upload.
type CanonicalRegistryReferences struct {
	Sessions map[string]struct{}
	Runs     map[string]struct{}
}

type CanonicalSessionRegistry struct {
	mu                 sync.RWMutex
	sessions           map[string]string
	runs               map[string]string
	path               string
	persistErr         error
	references         func() (CanonicalRegistryReferences, error)
	lastPruneAttemptAt time.Time
	pruneScanFailures  uint64
}

func NewCanonicalSessionRegistry() *CanonicalSessionRegistry {
	return &CanonicalSessionRegistry{sessions: make(map[string]string), runs: make(map[string]string)}
}

// PruneScanFailures reports the process-local count of fail-closed reference
// scan failures that prevented canonical registry pruning.
func (r *CanonicalSessionRegistry) PruneScanFailures() uint64 {
	if r == nil {
		return 0
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.pruneScanFailures
}

// OpenCanonicalSessionRegistry loads durable audit:flush acknowledgements from
// the runtime state directory. Invalid or insecure state fails closed.
func OpenCanonicalSessionRegistry(stateDir string) (*CanonicalSessionRegistry, error) {
	if stateDir == "" {
		return &CanonicalSessionRegistry{sessions: make(map[string]string), runs: make(map[string]string)}, nil
	}
	path := filepath.Join(stateDir, "transcripts", "canonical-sessions.json")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	r := &CanonicalSessionRegistry{path: path, sessions: make(map[string]string), runs: make(map[string]string)}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("canonical session registry must be a regular 0600 file")
	}
	if info.Size() > canonicalRegistryMaxBytes {
		return nil, errors.New("canonical session registry exceeds its size limit")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var state struct {
		Sessions map[string]string `json:"sessions"`
		Runs     map[string]string `json:"runs"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode canonical session registry: %w", err)
	}
	for id, canonical := range state.Sessions {
		if _, err := traceref.ParseID(id); err != nil {
			return nil, errors.New("canonical session registry has invalid session ID")
		}
		if _, err := traceref.ParseID(canonical); err != nil {
			return nil, errors.New("canonical session registry has invalid canonical session ID")
		}
	}
	for id, canonical := range state.Runs {
		if _, err := traceref.ParseID(id); err != nil {
			return nil, errors.New("canonical session registry has invalid run ID")
		}
		if _, err := traceref.ParseID(canonical); err != nil {
			return nil, errors.New("canonical session registry has invalid canonical run ID")
		}
	}
	if state.Sessions != nil {
		r.sessions = state.Sessions
	}
	if state.Runs != nil {
		r.runs = state.Runs
	}
	if len(r.sessions) > canonicalRegistryMaxIDs || len(r.runs) > canonicalRegistryMaxIDs {
		return nil, errors.New("canonical session registry exceeds its ID limit")
	}
	return r, nil
}

func (r *CanonicalSessionRegistry) ClearAfterTranscriptPurge() error {
	if r == nil {
		return errors.New("canonical transcript registry unavailable")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.sessions) == 0 && len(r.runs) == 0 {
		return nil
	}
	previousSessions, previousRuns := r.sessions, r.runs
	r.sessions, r.runs = make(map[string]string), make(map[string]string)
	if err := r.saveLocked(); err != nil {
		r.sessions, r.runs = previousSessions, previousRuns
		r.persistErr = err
		return err
	}
	r.persistErr = nil
	return nil
}

func (r *CanonicalSessionRegistry) saveLocked() error {
	if r.path == "" {
		return nil
	}
	data, err := json.Marshal(struct {
		Sessions map[string]string `json:"sessions"`
		Runs     map[string]string `json:"runs"`
	}{r.sessions, r.runs})
	if err != nil {
		return err
	}
	if len(data) > canonicalRegistryMaxBytes {
		return errors.New("canonical session registry exceeds its size limit")
	}
	dir := filepath.Dir(r.path)
	f, err := os.CreateTemp(dir, ".canonical-sessions-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, r.path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// ObserveFlush records the submitted session IDs from one successfully
// acknowledged batch, then applies the catalog's first-wins canonical pairs.
func (r *CanonicalSessionRegistry) ObserveFlush(submitted []string, ids CanonicalIDs) error {
	return r.ObserveTraceFlush(submitted, nil, ids)
}

func setCanonicalMapping(target map[string]string, submitted, canonical string) (changed, full bool) {
	if existing, ok := target[submitted]; ok {
		if existing == canonical {
			return false, false
		}
		target[submitted] = canonical
		return true, false
	}
	if len(target) >= canonicalRegistryMaxIDs {
		return false, true
	}
	target[submitted] = canonical
	return true, false
}

// ObserveTraceFlush retains IDs from a successfully acknowledged audit batch,
// applying any first-wins aliases returned by the catalog. The submitted lists
// contain only records accepted by that successful flush; IDs omitted from the
// response are canonical as submitted. Capacity exhaustion retains existing
// entries and fails closed for new IDs; no age expiry is inferred from IDs.
func (r *CanonicalSessionRegistry) SetReferenceProvider(provider func() (CanonicalRegistryReferences, error)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.references = provider
	r.mu.Unlock()
}

func (r *CanonicalSessionRegistry) PruneUnreferenced(references CanonicalRegistryReferences) error {
	if r == nil {
		return errors.New("canonical transcript session registry unavailable")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	prune := func(entries map[string]string, keep map[string]struct{}) {
		for submitted, canonical := range entries {
			_, submittedActive := keep[submitted]
			_, canonicalActive := keep[canonical]
			if !submittedActive && !canonicalActive {
				delete(entries, submitted)
				changed = true
			}
		}
	}
	prune(r.sessions, references.Sessions)
	prune(r.runs, references.Runs)
	if changed {
		r.persistErr = r.saveLocked()
	}
	return r.persistErr
}

func (r *CanonicalSessionRegistry) ObserveTraceFlush(submittedSessions, submittedRuns []string, ids CanonicalIDs) error {
	return r.observeTraceFlush(submittedSessions, submittedRuns, ids, true)
}

func (r *CanonicalSessionRegistry) observeTraceFlush(submittedSessions, submittedRuns []string, ids CanonicalIDs, allowPrune bool) error {
	if r == nil {
		return errors.New("canonical transcript session registry unavailable")
	}
	r.mu.Lock()
	changed, capacityReached := false, false
	addPair := func(target map[string]string, pair CanonicalID) {
		if _, err := traceref.ParseID(pair.Submitted); err != nil {
			return
		}
		if _, err := traceref.ParseID(pair.Canonical); err != nil {
			return
		}
		updated, full := setCanonicalMapping(target, pair.Submitted, pair.Canonical)
		changed, capacityReached = changed || updated, capacityReached || full
		updated, full = setCanonicalMapping(target, pair.Canonical, pair.Canonical)
		changed, capacityReached = changed || updated, capacityReached || full
	}
	// Apply explicit Catalog pairs first so an existing alias is never
	// overwritten by the self-canonical default for a later successful flush.
	for _, pair := range ids.Sessions {
		addPair(r.sessions, pair)
	}
	for _, pair := range ids.Runs {
		addPair(r.runs, pair)
	}
	addAccepted := func(target map[string]string, accepted []string) {
		for _, id := range accepted {
			if _, err := traceref.ParseID(id); err != nil {
				continue
			}
			if _, exists := target[id]; exists {
				continue
			}
			updated, full := setCanonicalMapping(target, id, id)
			changed, capacityReached = changed || updated, capacityReached || full
		}
	}
	addAccepted(r.sessions, submittedSessions)
	addAccepted(r.runs, submittedRuns)
	if changed {
		r.persistErr = r.saveLocked()
		if r.persistErr != nil {
			r.mu.Unlock()
			return r.persistErr
		}
	}
	provider := r.references
	shouldPrune := capacityReached && allowPrune && provider != nil && (r.lastPruneAttemptAt.IsZero() || time.Since(r.lastPruneAttemptAt) >= 5*time.Minute)
	if shouldPrune {
		r.lastPruneAttemptAt = time.Now()
	}
	r.mu.Unlock()
	if capacityReached && shouldPrune {
		references, err := provider()
		if err != nil {
			r.mu.Lock()
			r.pruneScanFailures++
			failures := r.pruneScanFailures
			r.mu.Unlock()
			slog.Warn("canonical registry prune reference scan failed; retaining all mappings", "failures", failures, "error", err)
			return fmt.Errorf("prune canonical transcript registry: %w", err)
		}
		if err := r.PruneUnreferenced(references); err != nil {
			return err
		}
		return r.observeTraceFlush(submittedSessions, submittedRuns, ids, false)
	}
	if capacityReached {
		return errors.New("canonical transcript registry reached its ID limit; existing entries were retained")
	}
	return nil
}

// IsCanonicalSession implements the transcript uploader gate. It returns false
// until audit:flush acknowledges the session and false for a remapped alias.
func (r *CanonicalSessionRegistry) IsCanonicalSession(ctx context.Context, id string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if _, err := traceref.ParseID(id); err != nil {
		return false, errors.New("invalid canonical transcript session ID")
	}
	if r == nil {
		return false, errors.New("canonical transcript session registry unavailable")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.persistErr != nil {
		return false, fmt.Errorf("canonical session registry persistence failed: %w", r.persistErr)
	}
	canonical, ok := r.sessions[id]
	return ok && canonical == id, nil
}

// ResolveCanonicalTrace returns the session/run IDs acknowledged by audit:flush.
func (r *CanonicalSessionRegistry) ResolveCanonicalTrace(ctx context.Context, trace traceref.TraceRef) (traceref.TraceRef, bool, error) {
	if err := ctx.Err(); err != nil {
		return traceref.TraceRef{}, false, err
	}
	if err := trace.Validate(); err != nil {
		return traceref.TraceRef{}, false, err
	}
	if r == nil {
		return traceref.TraceRef{}, false, errors.New("canonical transcript registry unavailable")
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.persistErr != nil {
		return traceref.TraceRef{}, false, fmt.Errorf("canonical session registry persistence failed: %w", r.persistErr)
	}
	session, sessionOK := r.sessions[trace.TraceSessionID.String()]
	if !sessionOK {
		return traceref.TraceRef{}, false, nil
	}
	trace.TraceSessionID, _ = traceref.ParseID(session)
	if run, ok := r.runs[trace.AgentRunID.String()]; ok {
		trace.AgentRunID, _ = traceref.ParseID(run)
	}
	if trace.ParentAgentRunID != nil {
		if parent, ok := r.runs[trace.ParentAgentRunID.String()]; ok {
			parsed, err := traceref.ParseID(parent)
			if err != nil {
				return traceref.TraceRef{}, false, err
			}
			trace.ParentAgentRunID = &parsed
		}
	}
	if trace.SpawnedByAgentRunID != nil {
		if spawned, ok := r.runs[trace.SpawnedByAgentRunID.String()]; ok {
			parsed, err := traceref.ParseID(spawned)
			if err != nil {
				return traceref.TraceRef{}, false, err
			}
			trace.SpawnedByAgentRunID = &parsed
		}
	}
	return trace, true, nil
}

// AuditYieldGate coordinates audit collector passes with one transcript upload
// batch. Audit flushes are priority work: newly appended audit data marks the
// gate pending, preventing a transcript batch from acquiring the lane.
type AuditYieldGate struct {
	mu               sync.Mutex
	changed          chan struct{}
	auditPending     bool
	auditRunning     bool
	transcriptActive bool
}

func NewAuditYieldGate() *AuditYieldGate {
	return &AuditYieldGate{changed: make(chan struct{}), auditPending: true}
}

func (g *AuditYieldGate) signalLocked() {
	close(g.changed)
	g.changed = make(chan struct{})
}

func (g *AuditYieldGate) MarkAuditPending() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.auditPending = true
	g.signalLocked()
	g.mu.Unlock()
}

// MarkAuditDrained clears pending only while the spool writer's lock is held
// and the collector has observed no remaining records.
func (g *AuditYieldGate) MarkAuditDrained() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.auditPending = false
	g.signalLocked()
	g.mu.Unlock()
}

// BeginAuditFlush takes the high-priority audit lane. It waits for an active
// transcript request to finish, but new transcript batches are denied while
// auditPending is set.
func (g *AuditYieldGate) BeginAuditFlush(ctx context.Context) (func(), error) {
	if g == nil {
		return func() {}, nil
	}
	for {
		g.mu.Lock()
		if !g.auditRunning && !g.transcriptActive {
			g.auditRunning = true
			g.mu.Unlock()
			var once sync.Once
			return func() { once.Do(func() { g.mu.Lock(); g.auditRunning = false; g.signalLocked(); g.mu.Unlock() }) }, nil
		}
		changed := g.changed
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-changed:
		}
	}
}

// BeginTranscriptBatch grants at most one transcript network batch and only
// while no audit flush is pending or active. A false admission is not an error.
func (g *AuditYieldGate) BeginTranscriptBatch(ctx context.Context) (func(), bool, error) {
	if g == nil {
		return nil, false, errors.New("audit-yield gate unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.auditPending || g.auditRunning || g.transcriptActive {
		return nil, false, nil
	}
	g.transcriptActive = true
	var once sync.Once
	return func() { once.Do(func() { g.mu.Lock(); g.transcriptActive = false; g.signalLocked(); g.mu.Unlock() }) }, true, nil
}
