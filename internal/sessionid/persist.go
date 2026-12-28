package sessionid

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/statedir"
	"github.com/google/uuid"
)

// FileName is the session map's file inside the runtime state directory.
const FileName = "sessions.json"

// fileVersion is the sessions.json schema version. A file with any other
// version is ignored, like a corrupt one.
const fileVersion = 1

type fileMap struct {
	Version  int           `json:"version"`
	Sessions []fileSession `json:"sessions"`
}

type fileSession struct {
	TraceSessionID   uuid.UUID `json:"trace_session_id"`
	Kind             string    `json:"kind"`
	HarnessSessionID string    `json:"harness_session_id"`
	Source           string    `json:"source"`
	LastUsed         time.Time `json:"last_used"`
	// KSKeys are hex sha256 digests of ks_ tokens, never raw tokens.
	KSKeys []string             `json:"ks_keys,omitempty"`
	Runs   map[string]uuid.UUID `json:"runs,omitempty"`
	// MintedHere is set on an SDK session whose ID this directory's runtime
	// minted, until a harness session takes it over or the catalog answers
	// with it. Without it, as in a file from an earlier release, the ID is not
	// taken over. Earlier releases ignore the field and drop it.
	MintedHere bool `json:"minted_here,omitempty"`
}

// MaxSessions is the most sessions a persisted Resolver keeps. Every write
// first drops the ones unused the longest above it.
const MaxSessions = 5000

// maxPIDSessions is the most process ID sessions kept, beside MaxSessions. They
// live in memory only; 100 is more harness processes than one machine is
// likely to run at once.
const maxPIDSessions = 100

// Trim counts what Open dropped from the file, and what it kept.
type Trim struct{ Expired, OverLimit, Kept int }

// Trimmed reports what Open dropped from the file.
func (r *Resolver) Trimmed() Trim { return r.trimmed }

// Open returns a Resolver persisted at <dir>/sessions.json. Entries expire
// ttl after their last use. A missing, corrupt or unknown-version file loads
// an empty map; expired entries are dropped on load. now is the clock used for
// last-use times (time.Now in production).
//
// The map is written by atomic rename, mode 0600, by one background writer.
// A mint of a session or run, or a ks remap, signals it; RunID never waits for
// the write, Resolve only to take over an SDK session, and a burst of changes
// coalesces into one write of the latest snapshot. Hits only refresh the last-use time in memory.
// Save writes synchronously (the daemon calls it periodically for last-use
// times), and Close stops the writer and saves, at shutdown.
func Open(dir string, ttl time.Duration, now func() time.Time) (*Resolver, error) {
	return openWith(dir, ttl, now, writeAtomic)
}

// openWith is Open with the file writer injected, for tests.
func openWith(dir string, ttl time.Duration, now func() time.Time, write func(path string, data []byte) error) (*Resolver, error) {
	if ttl <= 0 {
		return nil, fmt.Errorf("sessionid: ttl must be positive, got %s", ttl)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("sessionid: create state dir: %w", err)
	}
	r := New()
	r.path = filepath.Join(dir, FileName)
	r.ttl = ttl
	r.now = now
	r.write = write
	if err := r.readFile(r.path); err != nil {
		return nil, err
	}
	r.startWriter()
	if r.trimmed.Expired+r.trimmed.OverLimit > 0 {
		r.signal()
	}
	return r, nil
}

// Load returns a Resolver that starts with the map in dir and never writes it,
// for a process beside the one that opened it. Its harness sessions take over
// no session of the file, because the owner of the file would not know.
func Load(dir string, ttl time.Duration, now func() time.Time) (*Resolver, error) {
	r := New()
	r.ttl, r.now = ttl, now
	if err := r.readFile(filepath.Join(dir, FileName)); err != nil {
		return nil, err
	}
	for _, e := range r.sessions {
		e.minted = notMinted
	}
	return r, nil
}

func (r *Resolver) readFile(path string) error {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sessionid: read %s: %w", path, err)
	}
	r.readMap(raw)
	return nil
}

// readMap loads the contents of a session map file. Contents that are damaged
// or have another version load nothing.
func (r *Resolver) readMap(raw []byte) {
	var m fileMap
	if json.Unmarshal(raw, &m) == nil && m.Version == fileVersion && !m.repeatsID() {
		r.load(m, r.now())
	}
}

// repeatsID reports whether two entries have the same trace session ID. No
// release writes that, so such a file is damaged: loading it could put two
// harness sessions in one trace.
func (m fileMap) repeatsID() bool {
	seen := make(map[uuid.UUID]bool, len(m.Sessions))
	for _, fs := range m.Sessions {
		if seen[fs.TraceSessionID] {
			return true
		}
		seen[fs.TraceSessionID] = true
	}
	return false
}

// mintedHereFor reports whether fs is marked as minted here and is what mint
// writes for an SDK session: known by one token, and named after it.
func (fs *fileSession) mintedHereFor(k ksKey) bool {
	return fs.MintedHere && fs.Source == SourceKS && fs.Kind == kindCustom &&
		len(fs.KSKeys) == 1 && fs.HarnessSessionID == ksRef(k)
}

func (r *Resolver) load(m fileMap, now time.Time) {
	slices.SortFunc(m.Sessions, func(a, b fileSession) int { return a.LastUsed.Compare(b.LastUsed) })
	for _, fs := range m.Sessions {
		if fs.TraceSessionID.Version() != 7 || fs.Source == SourcePIDFallback {
			continue
		}
		e := &entry{
			session: Session{
				TraceSessionID:   fs.TraceSessionID,
				Kind:             fs.Kind,
				HarnessSessionID: fs.HarnessSessionID,
				Source:           fs.Source,
			},
			runs: fs.Runs,
		}
		r.touch(e, fs.LastUsed)
		e.capLastUsed(now)
		if r.expired(e, now) {
			r.trimmed.Expired++
			continue
		}
		r.sessions[fs.TraceSessionID] = e
		if fs.Source == SourceHarness {
			e.harnessKeyed = true
			r.harness[harnessKey{kind: fs.Kind, native: fs.HarnessSessionID}] = fs.TraceSessionID
		}
		for _, h := range fs.KSKeys {
			var k ksKey
			if b, err := hex.DecodeString(h); err == nil && len(b) == len(k) {
				copy(k[:], b)
				r.ks[k] = fs.TraceSessionID
				if fs.mintedHereFor(k) {
					e.minted = mintedHere
				}
			}
		}
	}
	loaded := len(r.sessions)
	r.prune(now)
	r.trimmed.Kept = len(r.sessions)
	r.trimmed.OverLimit = loaded - r.trimmed.Kept
}

// Save writes the map now, with current last-use times, and drops expired
// entries. It is a no-op for an in-memory Resolver.
func (r *Resolver) Save() error {
	err := r.persist()
	r.setWriteErr(err)
	return err
}

// Close stops the background writer and saves the map. Later calls return
// the first result. Changes made after Close are kept in memory only.
func (r *Resolver) Close() error {
	r.closeOnce.Do(func() {
		if r.stop != nil {
			close(r.stop)
			<-r.done
		}
		r.closeErr = r.Save()
	})
	return r.closeErr
}

// Err returns the error of the most recent write, background or Save, or nil
// if it succeeded. The daemon logs it; a later successful write clears it.
func (r *Resolver) Err() error {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	return r.writeErr
}

func (r *Resolver) setWriteErr(err error) {
	r.errMu.Lock()
	r.writeErr = err
	r.errMu.Unlock()
}

// startWriter starts the background writer. Call it once, after path, ttl
// and write are set and before the Resolver is shared.
func (r *Resolver) startWriter() {
	r.wake = make(chan struct{}, 1)
	r.stop = make(chan struct{})
	r.done = make(chan struct{})
	go func() {
		defer close(r.done)
		for {
			select {
			case <-r.stop:
				return
			case <-r.wake:
				r.setWriteErr(r.persist())
			}
		}
	}()
}

// signal asks the background writer for a write without blocking. If a
// signal is already pending, that write will include this change.
func (r *Resolver) signal() {
	if r.wake == nil {
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

// persist snapshots the map under mu, then encodes and writes it under
// writeMu only, so hits are never blocked by file I/O. A snapshot older than
// the last one written is skipped: the newer file already holds its changes.
func (r *Resolver) persist() error {
	if r.path == "" {
		return nil
	}
	r.mu.Lock()
	m := r.snapshotLocked()
	r.seq++
	seq := r.seq
	r.mu.Unlock()

	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	if seq <= r.written {
		return nil
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return fmt.Errorf("sessionid: encode: %w", err)
	}
	if err := r.write(r.path, raw); err != nil {
		return err
	}
	r.written = seq
	return nil
}

// snapshotLocked prunes expired entries and copies the persistable state.
// r.mu must be held.
func (r *Resolver) snapshotLocked() fileMap {
	r.prune(r.now())
	m := fileMap{Version: fileVersion, Sessions: make([]fileSession, 0, len(r.sessions))}
	index := make(map[uuid.UUID]int, len(r.sessions))
	for id, e := range r.sessions {
		if e.session.Source == SourcePIDFallback {
			continue
		}
		var runs map[string]uuid.UUID
		if len(e.runs) > 0 {
			runs = make(map[string]uuid.UUID, len(e.runs))
			for k, v := range e.runs {
				runs[k] = v
			}
		}
		sess := e.session
		if e.minted == mintTaking {
			sess = e.takenOver()
		}
		index[id] = len(m.Sessions)
		m.Sessions = append(m.Sessions, fileSession{
			TraceSessionID:   id,
			Kind:             sess.Kind,
			HarnessSessionID: sess.HarnessSessionID,
			Source:           sess.Source,
			LastUsed:         e.lastUsed,
			Runs:             runs,
			MintedHere:       e.minted == mintedHere,
		})
	}
	for k, id := range r.ks {
		if i, ok := index[id]; ok {
			m.Sessions[i].KSKeys = append(m.Sessions[i].KSKeys, hex.EncodeToString(k[:]))
		}
	}
	return m
}

// capLastUsed limits a last use ahead of the clock to now, so the entry does
// not expire late.
func (e *entry) capLastUsed(now time.Time) {
	if e.lastUsed.After(now) {
		e.lastUsed = now
	}
}

// prune drops expired sessions, then those unused the longest above
// MaxSessions, and every key pointing at a dropped one. Process ID sessions
// are never saved, so they have their own limit, maxPIDSessions.
func (r *Resolver) prune(now time.Time) {
	pids := 0
	for id, e := range r.sessions {
		e.capLastUsed(now)
		if r.expired(e, now) {
			delete(r.sessions, id)
		} else if e.session.Source == SourcePIDFallback {
			pids++
		}
	}
	if saved := len(r.sessions) - pids; saved > MaxSessions || pids > maxPIDSessions {
		newestFirst := slices.SortedFunc(maps.Values(r.sessions), func(a, b *entry) int {
			return cmp.Compare(b.used, a.used)
		})
		saved, pids = 0, 0
		for _, e := range newestFirst {
			kept, limit := &saved, MaxSessions
			if e.session.Source == SourcePIDFallback {
				kept, limit = &pids, maxPIDSessions
			}
			if *kept++; *kept > limit {
				delete(r.sessions, e.session.TraceSessionID)
			}
		}
	}
	for k, id := range r.harness {
		if _, ok := r.sessions[id]; !ok {
			delete(r.harness, k)
		}
	}
	for k, id := range r.ks {
		if _, ok := r.sessions[id]; !ok {
			delete(r.ks, k)
		}
	}
}

// writeAtomic writes data to a 0600 temp file beside path, syncs it and
// renames it over path, so a reader never sees a partial file. It then syncs
// the directory, so that a power cut does not bring the earlier file back. An
// error of that sync is an error of the write, although the new file is there.
func writeAtomic(path string, data []byte) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+FileName+".*")
	if err != nil {
		return fmt.Errorf("sessionid: create temp file: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	// CreateTemp already uses 0600; chmod guards against an unusual umask
	// or platform default.
	if err = tmp.Chmod(0o600); err == nil {
		_, err = tmp.Write(data)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("sessionid: write %s: %w", tmp.Name(), err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("sessionid: rename into %s: %w", path, err)
	}
	if err = statedir.Sync(filepath.Dir(path)); err != nil {
		return fmt.Errorf("sessionid: sync the directory of %s: %w", path, err)
	}
	return nil
}
