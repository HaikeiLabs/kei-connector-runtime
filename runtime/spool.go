package runtime

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
)

const (
	defaultAuditMaxBytes    int64 = 100 << 20
	auditSegmentsPerCap           = 10
	lifecycleCeilingPercent       = 90
	auditSegmentSeqDigits         = 10
)

const (
	EventClassDecision    = "decision"
	EventClassLifecycle   = "lifecycle"
	EventClassHarnessTool = "harness_tool"
	EventClassCredential  = "credential"
)

var (
	errLifecycleBudget = errors.New("audit spool: lifecycle record refused; spool space is reserved for decisions")
	errRecordTooLarge  = errors.New("audit spool: record exceeds the spool cap")
)

type spoolLoss struct {
	EvictedSegments    int64 `json:"evicted_segments"`
	EvictedRecords     int64 `json:"evicted_records"`
	EvictedBytes       int64 `json:"evicted_bytes"`
	LifecycleRefused   int64 `json:"lifecycle_refused"`
	HarnessToolRefused int64 `json:"harness_tool_refused"`
	CredentialRefused  int64 `json:"credential_refused"`
	OversizeRefused    int64 `json:"oversize_refused"`
}

type spoolMeta struct {
	NextSeq uint64    `json:"next_seq"`
	Loss    spoolLoss `json:"loss"`
}

type spoolSegment struct {
	seq  uint64
	path string
	size int64
}

var auditYieldGates sync.Map // canonical audit path -> *AuditYieldGate

// RegisterAuditYieldGate connects every AuditSpool opened for path to the
// collector/uploader priority gate. The returned function unregisters it.
func RegisterAuditYieldGate(path string, gate *AuditYieldGate) func() {
	key, err := filepath.Abs(path)
	if err != nil || path == "" || gate == nil {
		return func() {}
	}
	key = filepath.Clean(key)
	auditYieldGates.Store(key, gate)
	return func() { auditYieldGates.CompareAndDelete(key, gate) }
}

func registeredAuditYieldGate(path string) *AuditYieldGate {
	key, err := filepath.Abs(path)
	if err != nil {
		return nil
	}
	if value, ok := auditYieldGates.Load(filepath.Clean(key)); ok {
		gate, _ := value.(*AuditYieldGate)
		return gate
	}
	return nil
}

type AuditSpool struct {
	path      string
	maxBytes  int64
	dirMode   os.FileMode
	fileMode  os.FileMode
	yieldGate *AuditYieldGate
}

// SetAuditYieldGate connects audit appends to transcript uploader priority.
// Call before sharing the spool with producers.
func (s *AuditSpool) SetAuditYieldGate(gate *AuditYieldGate) { s.yieldGate = gate }

func NewAuditSpool(path string, maxBytes int64) *AuditSpool {
	if maxBytes <= 0 {
		maxBytes = defaultAuditMaxBytes
	}
	maxBytes = min(maxBytes, math.MaxInt64/100) // room for the percentage below
	return &AuditSpool{path: path, maxBytes: maxBytes, dirMode: 0o755, fileMode: 0o644, yieldGate: registeredAuditYieldGate(path)}
}

// NewPrivateAuditSpool is an AuditSpool whose directory is created 0700 and
// whose lock and active files are created 0600. The harness-tool spool under
// the runtime state directory uses it.
func NewPrivateAuditSpool(path string, maxBytes int64) *AuditSpool {
	s := NewAuditSpool(path, maxBytes)
	s.dirMode, s.fileMode = 0o700, 0o600
	return s
}

func (s *AuditSpool) segmentBytes() int64 {
	if n := s.maxBytes / auditSegmentsPerCap; n > 0 {
		return n
	}
	return 1
}

func (s *AuditSpool) lockPath() string      { return s.path + ".lock" }
func (s *AuditSpool) metaPath() string      { return s.path + ".meta" }
func (s *AuditSpool) collectorPath() string { return s.path + ".state" }
func (s *AuditSpool) segmentPath(seq uint64) string {
	return fmt.Sprintf("%s.%0*d", s.path, auditSegmentSeqDigits, seq)
}

func (s *AuditSpool) withLock(fn func() error) error {
	return s.withLockContext(context.Background(), fn)
}

// errSpoolLockHeld means that ctx ended while another process held the lock.
var errSpoolLockHeld = errors.New("the queue's lock is held by another process")

// withLockContext runs fn under the queue's lock. It waits for the lock until
// ctx ends, and takes a free lock even after that.
func (s *AuditSpool) withLockContext(ctx context.Context, fn func() error) error {
	f, err := os.OpenFile(s.lockPath(), os.O_CREATE|os.O_RDONLY, s.fileMode)
	if err != nil {
		return fmt.Errorf("open spool lock: %w", err)
	}
	err = flock(f, syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		locked := make(chan error, 1)
		go func() { locked <- flock(f, syscall.LOCK_EX) }()
		select {
		case err = <-locked:
		case <-ctx.Done():
			// The wait cannot be cancelled. Closing the file gives the lock
			// back as soon as the wait gets it.
			go func() { <-locked; _ = f.Close() }()
			return fmt.Errorf("%w: %w", errSpoolLockHeld, ctx.Err())
		}
	}
	defer func() { _ = f.Close() }()
	if err != nil {
		return fmt.Errorf("lock spool: %w", err)
	}
	defer func() { _ = flock(f, syscall.LOCK_UN) }()
	return fn()
}

func flock(f *os.File, how int) error {
	for {
		if err := syscall.Flock(int(f.Fd()), how); !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func (s *AuditSpool) Append(class string, record []byte) error {
	if s.path == "" {
		return nil
	}
	switch class {
	case EventClassDecision:
	case EventClassLifecycle, EventClassHarnessTool, EventClassCredential:
		// Without its class the record would be read back as a decision.
		if got := recordEventClass(record); got != class {
			return fmt.Errorf("audit spool: %s record has event_class %q", class, got)
		}
	default:
		return fmt.Errorf("audit spool: unknown event class %q", class)
	}
	if bytes.IndexByte(record, '\n') >= 0 {
		return errors.New("audit spool: record contains a newline")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), s.dirMode); err != nil {
		return err
	}
	line := make([]byte, 0, len(record)+1)
	line = append(append(line, record...), '\n')
	return s.withLock(func() error {
		// Publish audit priority while holding the same spool lock used by the
		// collector's drained check, before the append can become visible.
		if s.yieldGate != nil {
			s.yieldGate.MarkAuditPending()
		}
		return s.appendLocked(class, line)
	})
}

func (s *AuditSpool) appendLocked(class string, line []byte) error {
	meta := s.readMeta()
	segs, err := s.segments()
	if err != nil {
		return err
	}
	activeSize, err := s.endCutLine()
	if err != nil {
		return err
	}
	total := activeSize
	for _, seg := range segs {
		total += seg.size
	}
	n := int64(len(line))

	if recordClass := recordEventClass(line); recordClass != "" && recordClass != EventClassDecision && total+n > s.maxBytes*lifecycleCeilingPercent/100 {
		switch recordClass {
		case EventClassLifecycle:
			meta.Loss.LifecycleRefused++
		case EventClassHarnessTool:
			meta.Loss.HarnessToolRefused++
		case EventClassCredential:
			meta.Loss.CredentialRefused++
		}
		if err := s.writeMeta(meta); err != nil {
			return err
		}
		return errLifecycleBudget
	}
	if n > s.maxBytes {
		meta.Loss.OversizeRefused++
		if err := s.writeMeta(meta); err != nil {
			return err
		}
		return errRecordTooLarge
	}

	rotate := activeSize > 0 && activeSize+n > s.segmentBytes()
	if rotate {
		segs = append(segs, spoolSegment{seq: s.takeSeq(&meta, segs), path: s.path, size: activeSize})
	}
	evict := 0
	for ; total+n > s.maxBytes && evict < len(segs); evict++ {
		s.countEvicted(&meta, segs[evict])
		total -= segs[evict].size
	}
	if rotate || evict > 0 {
		// The count and the number first: a crash after this counts a segment
		// twice or skips a number, and never leaves a loss out or uses a number
		// again.
		if err := s.writeMeta(meta); err != nil {
			return err
		}
		if rotate {
			sealed := &segs[len(segs)-1]
			if sealed.path, err = s.sealAs(sealed.seq); err != nil {
				return err
			}
		}
		for _, seg := range segs[:evict] {
			_ = os.Remove(seg.path)
		}
		if err := syncDir(filepath.Dir(s.path)); err != nil {
			return err
		}
	}

	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, s.fileMode)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(line); err != nil {
		return err
	}
	return f.Sync()
}

// endCutLine returns the size of the active file. A write that stopped part way,
// for example on a full disk, left a last line without its newline: endCutLine
// ends it, so that the next record gets a line of its own. The collector reports
// the line if the record on it is not whole.
func (s *AuditSpool) endCutLine() (int64, error) {
	size, err := fileSize(s.path)
	if err != nil || size == 0 {
		return 0, err
	}
	f, err := os.OpenFile(s.path, os.O_APPEND|os.O_RDWR, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, size-1); err != nil {
		return 0, err
	}
	if last[0] == '\n' {
		return size, nil
	}
	if _, err := f.Write([]byte{'\n'}); err != nil {
		return 0, err
	}
	return size + 1, f.Sync()
}

// takeSeq returns the number of the next segment and marks it used in meta,
// which the caller saves before it calls sealAs. The number is above every
// segment and above the collector's position, also when .meta is behind, so
// that position never matches a later segment.
func (s *AuditSpool) takeSeq(meta *spoolMeta, segs []spoolSegment) uint64 {
	seq := max(meta.NextSeq, 1)
	if n := len(segs); n > 0 {
		seq = max(seq, segs[n-1].seq+1)
	}
	if st, err := readCollectorState(s.collectorPath()); err == nil {
		seq = max(seq, st.Segment+1)
	}
	meta.NextSeq = seq + 1
	return seq
}

// sealAs turns the active file into segment seq and returns its path.
func (s *AuditSpool) sealAs(seq uint64) (string, error) {
	path := s.segmentPath(seq)
	if err := os.Rename(s.path, path); err != nil {
		return "", fmt.Errorf("rotate audit spool: %w", err)
	}
	return path, nil
}

// countEvicted adds the unsent records of seg to the loss in meta.
func (s *AuditSpool) countEvicted(meta *spoolMeta, seg spoolSegment) {
	lines, _ := countSpoolLines(seg.path)
	if st, err := readCollectorState(s.collectorPath()); err == nil && st.Segment == seg.seq {
		lines -= int64(st.LinesSent)
		if lines < 0 {
			lines = 0
		}
	}
	meta.Loss.EvictedSegments++
	meta.Loss.EvictedRecords += lines
	meta.Loss.EvictedBytes += seg.size
}

func (s *AuditSpool) sealActiveLocked(meta *spoolMeta, floorSeq uint64) (uint64, error) {
	if meta.NextSeq < floorSeq {
		meta.NextSeq = floorSeq
	}
	activeSize, err := s.endCutLine()
	if err != nil || activeSize == 0 {
		return 0, err
	}
	segs, err := s.segments()
	if err != nil {
		return 0, err
	}
	seq := s.takeSeq(meta, segs)
	if err := s.writeMeta(*meta); err != nil {
		return 0, err
	}
	if _, err := s.sealAs(seq); err != nil {
		return 0, err
	}
	return seq, syncDir(filepath.Dir(s.path))
}

func (s *AuditSpool) segments() ([]spoolSegment, error) {
	dir := filepath.Dir(s.path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("list audit spool: %w", err)
	}
	prefix := filepath.Base(s.path) + "."
	var segs []spoolSegment
	for _, e := range entries {
		name := e.Name()
		if !strings.HasPrefix(name, prefix) || e.IsDir() {
			continue
		}
		suffix := name[len(prefix):]
		if len(suffix) != auditSegmentSeqDigits {
			continue
		}
		seq, err := strconv.ParseUint(suffix, 10, 64)
		if err != nil {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		segs = append(segs, spoolSegment{seq: seq, path: filepath.Join(dir, name), size: info.Size()})
	}
	sort.Slice(segs, func(i, j int) bool { return segs[i].seq < segs[j].seq })
	return segs, nil
}

func (s *AuditSpool) readMeta() spoolMeta {
	var meta spoolMeta
	data, err := os.ReadFile(s.metaPath())
	if err != nil {
		return meta
	}
	_ = json.Unmarshal(data, &meta)
	return meta
}

func (s *AuditSpool) writeMeta(meta spoolMeta) error {
	data, err := json.Marshal(meta)
	if err != nil {
		return err
	}
	return writeFileAtomic(s.metaPath(), data)
}

func recordEventClass(record []byte) string {
	var probe struct {
		EventClass string `json:"event_class"`
	}
	_ = json.Unmarshal(record, &probe)
	return probe.EventClass
}

func nextSpoolLine(r *bufio.Reader) ([]byte, error) {
	for {
		line, err := r.ReadBytes('\n')
		if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
			return trimmed, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

func countSpoolLines(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReader(f)
	var n int64
	for {
		if _, err := nextSpoolLine(r); err != nil {
			if errors.Is(err, io.EOF) {
				return n, nil
			}
			return n, err
		}
		n++
	}
}

func fileSize(path string) (int64, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	return info.Size(), nil
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}()

	if err := tmp.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace %s: %w", filepath.Base(path), err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("sync directory: %w", err)
	}
	return nil
}
