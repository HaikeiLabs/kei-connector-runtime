package transcript

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// pushReplayIndexWindow bounds keyed duplicate fingerprints retained after
// compaction. Older compacted sequences are rejected as outside the window;
// newer records in the same request are still durably accepted before 409.
const pushReplayIndexWindow = 2000

// pushSourceCursor is the durable C8b cursor for one SDK source. Offset points
// at the first record not covered by a non-tail chunk; tail uploads never move
// it, so later tails are rebuilt from the same deterministic boundary.
type pushSourceCheckpoint struct {
	Epoch                  uint64    `json:"epoch"`
	Offset                 int64     `json:"offset"`
	LastAcceptedRecordSeq  uint64    `json:"last_accepted_record_seq"`
	LastSealedRecordSeq    uint64    `json:"last_sealed_record_seq"`
	NextChunkSeq           uint64    `json:"next_chunk_seq"`
	LastTailRecordSeq      uint64    `json:"last_tail_record_seq"`
	LastTailUploadAt       time.Time `json:"last_tail_upload_at,omitempty"`
	LastRecordAt           time.Time `json:"last_record_at,omitempty"`
	CanonicalWaitStartedAt time.Time `json:"canonical_wait_started_at,omitempty"`
	CanonicalWaitAttempts  uint32    `json:"canonical_wait_attempts,omitempty"`
	Closed                 bool      `json:"closed,omitempty"`
	IdleClosed             bool      `json:"idle_closed,omitempty"`
	IdleRetiring           bool      `json:"idle_retiring,omitempty"`
	CompactionPending      bool      `json:"compaction_pending,omitempty"`
	CompactionTailSize     int64     `json:"compaction_tail_size,omitempty"`
	CompactionTailHMAC     string    `json:"compaction_tail_hmac,omitempty"`
}

type pushSourceCursor struct {
	Epoch                  uint64            `json:"epoch"`
	Offset                 int64             `json:"offset"`
	LastAcceptedRecordSeq  uint64            `json:"last_accepted_record_seq"`
	LastSealedRecordSeq    uint64            `json:"last_sealed_record_seq"`
	NextChunkSeq           uint64            `json:"next_chunk_seq"`
	LastTailRecordSeq      uint64            `json:"last_tail_record_seq"`
	LastTailUploadAt       time.Time         `json:"last_tail_upload_at,omitempty"`
	LastRecordAt           time.Time         `json:"last_record_at,omitempty"`
	CanonicalWaitStartedAt time.Time         `json:"canonical_wait_started_at,omitempty"`
	CanonicalWaitAttempts  uint32            `json:"canonical_wait_attempts,omitempty"`
	Closed                 bool              `json:"closed,omitempty"`
	IdleClosed             bool              `json:"idle_closed,omitempty"`
	IdleRetiring           bool              `json:"idle_retiring,omitempty"`
	ReplayDigests          map[uint64]string `json:"replay_digests,omitempty"`
	CompactionPending      bool              `json:"compaction_pending,omitempty"`
	CompactionTailSize     int64             `json:"compaction_tail_size,omitempty"`
	CompactionTailHMAC     string            `json:"compaction_tail_hmac,omitempty"`
}

func (s *PushSource) cursorPath(runID string) string {
	return filepath.Join(s.backlog.dir, "sdk", runID+".cursor.json")
}

func (s *PushSource) checkpointPath(runID string) string {
	return filepath.Join(s.backlog.dir, "sdk", runID+".checkpoint.json")
}

func checkpointFromCursor(cursor pushSourceCursor) pushSourceCheckpoint {
	if cursor.Closed && cursor.Offset == 0 && len(cursor.ReplayDigests) == 0 && cursor.LastSealedRecordSeq >= cursor.LastAcceptedRecordSeq && !cursor.CompactionPending {
		return pushSourceCheckpoint{
			Epoch: cursor.Epoch, LastAcceptedRecordSeq: cursor.LastAcceptedRecordSeq,
			LastSealedRecordSeq: cursor.LastSealedRecordSeq, NextChunkSeq: cursor.NextChunkSeq,
			Closed: true, IdleClosed: cursor.IdleClosed,
		}
	}
	return pushSourceCheckpoint{
		Epoch: cursor.Epoch, Offset: cursor.Offset,
		LastAcceptedRecordSeq: cursor.LastAcceptedRecordSeq, LastSealedRecordSeq: cursor.LastSealedRecordSeq,
		NextChunkSeq: cursor.NextChunkSeq, LastTailRecordSeq: cursor.LastTailRecordSeq,
		LastTailUploadAt: cursor.LastTailUploadAt, LastRecordAt: cursor.LastRecordAt,
		CanonicalWaitStartedAt: cursor.CanonicalWaitStartedAt, CanonicalWaitAttempts: cursor.CanonicalWaitAttempts,
		Closed: cursor.Closed, IdleClosed: cursor.IdleClosed, IdleRetiring: cursor.IdleRetiring,
		CompactionPending: cursor.CompactionPending, CompactionTailSize: cursor.CompactionTailSize,
		CompactionTailHMAC: cursor.CompactionTailHMAC,
	}
}

func cursorFromCheckpoint(checkpoint pushSourceCheckpoint) pushSourceCursor {
	return pushSourceCursor{
		Epoch: checkpoint.Epoch, Offset: checkpoint.Offset,
		LastAcceptedRecordSeq: checkpoint.LastAcceptedRecordSeq, LastSealedRecordSeq: checkpoint.LastSealedRecordSeq,
		NextChunkSeq: checkpoint.NextChunkSeq, LastTailRecordSeq: checkpoint.LastTailRecordSeq,
		LastTailUploadAt: checkpoint.LastTailUploadAt, LastRecordAt: checkpoint.LastRecordAt,
		CanonicalWaitStartedAt: checkpoint.CanonicalWaitStartedAt, CanonicalWaitAttempts: checkpoint.CanonicalWaitAttempts,
		Closed: checkpoint.Closed, IdleClosed: checkpoint.IdleClosed, IdleRetiring: checkpoint.IdleRetiring,
		CompactionPending: checkpoint.CompactionPending, CompactionTailSize: checkpoint.CompactionTailSize,
		CompactionTailHMAC: checkpoint.CompactionTailHMAC,
	}
}

func writePushJSONAtomic(path, dir string, data []byte) error {
	file, err := os.CreateTemp(dir, ".cursor-*")
	if err != nil {
		return err
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDirectory(dir)
}

func writePushCursorFiles(dir, runID string, cursor pushSourceCursor) error {
	checkpointData, err := json.Marshal(checkpointFromCursor(cursor))
	if err != nil {
		return err
	}
	checkpointPath := filepath.Join(dir, runID+".checkpoint.json")
	if err := writePushJSONAtomic(checkpointPath, dir, checkpointData); err != nil {
		return err
	}
	cursorData, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	return writePushJSONAtomic(filepath.Join(dir, runID+".cursor.json"), dir, cursorData)
}

func loadFenceCursorState(dir, runID string) (pushSourceCursor, bool, error) {
	cursorPath := filepath.Join(dir, runID+".cursor.json")
	checkpointPath := filepath.Join(dir, runID+".checkpoint.json")
	var cursor pushSourceCursor
	cursorOK := false
	if info, err := os.Lstat(cursorPath); err == nil {
		if info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Size() <= 1<<20 {
			if data, err := os.ReadFile(cursorPath); err == nil && json.Unmarshal(data, &cursor) == nil && cursor.Epoch > 0 && cursor.Offset >= 0 && len(cursor.ReplayDigests) <= pushReplayIndexWindow && validReplayDigests(cursor.ReplayDigests) {
				cursorOK = true
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return pushSourceCursor{}, false, err
	}
	info, err := os.Lstat(checkpointPath)
	if errors.Is(err, os.ErrNotExist) {
		return cursor, cursorOK, nil
	}
	if err != nil {
		return pushSourceCursor{}, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return pushSourceCursor{}, false, errors.New("SDK transcript checkpoint is invalid or exceeds its bound")
	}
	data, err := os.ReadFile(checkpointPath)
	if err != nil {
		return pushSourceCursor{}, false, err
	}
	var checkpoint pushSourceCheckpoint
	if err := json.Unmarshal(data, &checkpoint); err != nil || checkpoint.Epoch == 0 || checkpoint.Offset < 0 || checkpoint.CompactionTailSize < 0 {
		return pushSourceCursor{}, false, errors.New("SDK transcript checkpoint is corrupt")
	}
	if cursorOK {
		replay := cursor.ReplayDigests
		cursor = cursorFromCheckpoint(checkpoint)
		cursor.ReplayDigests = replay
		return cursor, true, nil
	}
	return cursorFromCheckpoint(checkpoint), true, nil
}

func (s *PushSource) loadPushCheckpoint(runID string) (pushSourceCheckpoint, bool, error) {
	path := s.checkpointPath(runID)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return pushSourceCheckpoint{}, false, nil
	}
	if err != nil {
		return pushSourceCheckpoint{}, false, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 4096 {
		return pushSourceCheckpoint{}, false, errors.New("SDK transcript checkpoint is invalid or exceeds its bound")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return pushSourceCheckpoint{}, false, err
	}
	var checkpoint pushSourceCheckpoint
	if err := json.Unmarshal(data, &checkpoint); err != nil || checkpoint.Epoch == 0 || checkpoint.Offset < 0 || checkpoint.CompactionTailSize < 0 {
		return pushSourceCheckpoint{}, false, errors.New("SDK transcript checkpoint is corrupt")
	}
	return checkpoint, true, nil
}

func openPushReplayKey(sdkDir string) ([]byte, error) {
	path := filepath.Join(sdkDir, "replay-hmac.key")
	read := func() ([]byte, error) {
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() != sha256.Size {
			return nil, errors.New("SDK replay HMAC key must be a regular 0600 32-byte file")
		}
		return os.ReadFile(path)
	}
	key, err := read()
	if err == nil {
		return key, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key = make([]byte, sha256.Size)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return read()
	}
	if err != nil {
		return nil, err
	}
	if _, err := file.Write(key); err != nil {
		file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		_ = os.Remove(path)
		return nil, err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}
	if err := syncDirectory(sdkDir); err != nil {
		return nil, err
	}
	return key, nil
}

func (s *PushSource) replayFingerprint(record []byte) string {
	mac := hmac.New(sha256.New, s.replayKey)
	_, _ = mac.Write(record)
	return hex.EncodeToString(mac.Sum(nil))
}

func trimPushReplayDigests(digests map[uint64]string) {
	if len(digests) <= pushReplayIndexWindow {
		return
	}
	sequences := make([]uint64, 0, len(digests))
	for sequence := range digests {
		sequences = append(sequences, sequence)
	}
	sort.Slice(sequences, func(i, j int) bool { return sequences[i] < sequences[j] })
	for _, sequence := range sequences[:len(sequences)-pushReplayIndexWindow] {
		delete(digests, sequence)
	}
}

func (s *PushSource) compactSourceLocked(runID string, cursor *pushSourceCursor) error {
	s.backlog.mu.Lock()
	defer s.backlog.mu.Unlock()
	return s.compactSourceBacklogLocked(runID, cursor)
}

// compactSourceBacklogLocked requires s.backlog.mu to be held by the caller.
func (s *PushSource) compactSourceBacklogLocked(runID string, cursor *pushSourceCursor) error {
	if cursor.Offset <= 0 {
		return nil
	}
	b := s.backlog
	path := filepath.Join(b.dir, "sdk", runID+".jsonl")
	if err := s.backfillReplayDigestsLocked(path, cursor, cursor.Offset); err != nil {
		return err
	}
	// Persist the replay window before making compaction pending so checkpoint
	// recovery can still verify retries if power fails between cursor writes.
	if err := s.savePushCursor(runID, *cursor); err != nil {
		return err
	}
	temp := path + ".compact.tmp"
	backup := path + ".compact.bak"
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	info, err := source.Stat()
	if err != nil {
		source.Close()
		return err
	}
	if cursor.Offset > info.Size() {
		source.Close()
		return errors.New("SDK source cursor offset exceeds source size during compaction")
	}
	if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		source.Close()
		return err
	}
	out, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		source.Close()
		return err
	}
	_, copyErr := io.Copy(out, io.NewSectionReader(source, cursor.Offset, info.Size()-cursor.Offset))
	closeSourceErr := source.Close()
	if copyErr == nil {
		copyErr = out.Sync()
	}
	closeOutErr := out.Close()
	if copyErr != nil || closeSourceErr != nil || closeOutErr != nil {
		_ = os.Remove(temp)
		return errors.Join(copyErr, closeSourceErr, closeOutErr)
	}
	tailSize, tailHMAC, err := s.pushFileHMAC(temp)
	if err != nil {
		_ = os.Remove(temp)
		return err
	}
	cursor.CompactionPending = true
	cursor.CompactionTailSize = tailSize
	cursor.CompactionTailHMAC = tailHMAC
	if err := s.savePushCursor(runID, *cursor); err != nil {
		return err
	}
	if _, err := os.Stat(backup); err == nil {
		return errors.New("SDK source compaction backup already exists")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.Rename(path, backup); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Rename(backup, path)
		return err
	}
	if err := syncDirectory(filepath.Dir(path)); err != nil {
		return err
	}
	cursor.Offset = 0
	cursor.CompactionPending = false
	cursor.CompactionTailSize = 0
	cursor.CompactionTailHMAC = ""
	if err := s.savePushCursor(runID, *cursor); err != nil {
		return err
	}
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func (s *PushSource) backfillReplayDigestsLocked(path string, cursor *pushSourceCursor, through int64) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	if cursor.ReplayDigests == nil {
		cursor.ReplayDigests = make(map[uint64]string)
	}
	reader := bufio.NewReaderSize(file, 64<<10)
	var consumed int64
	for consumed < through {
		line, lineBytes, readErr := readPushLine(reader, keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
		if len(line) == 0 || readErr != nil && readErr != io.EOF {
			return errors.New("cannot backfill SDK replay fingerprints before compaction")
		}
		consumed += int64(lineBytes)
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		var entry pushSourceEntry
		if json.Unmarshal(line, &entry) != nil || !json.Valid(entry.Record) {
			continue
		}
		var record struct {
			RecordSeq uint64 `json:"record_seq"`
		}
		if json.Unmarshal(entry.Record, &record) == nil && record.RecordSeq > 0 {
			cursor.ReplayDigests[record.RecordSeq] = s.replayFingerprint(entry.Record)
			trimPushReplayDigests(cursor.ReplayDigests)
		}
	}
	return nil
}

func (s *PushSource) pushFileHMAC(path string) (int64, string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return 0, "", errors.New("SDK compaction file must be regular with mode 0600")
	}
	file, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	info, err = file.Stat()
	if err != nil {
		return 0, "", err
	}
	mac := hmac.New(sha256.New, s.replayKey)
	if _, err := io.Copy(mac, file); err != nil {
		return 0, "", err
	}
	return info.Size(), hex.EncodeToString(mac.Sum(nil)), nil
}

func (s *PushSource) recoverPushCompactionLocked(runID string, cursor *pushSourceCursor) error {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	temp, backup := path+".compact.tmp", path+".compact.bak"
	if !cursor.CompactionPending {
		for _, orphan := range []string{temp, backup} {
			if err := os.Remove(orphan); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		return nil
	}
	matches := func(candidate string) (bool, error) {
		size, digest, err := s.pushFileHMAC(candidate)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		return size == cursor.CompactionTailSize && digest == cursor.CompactionTailHMAC, nil
	}
	currentMatches, err := matches(path)
	if err != nil {
		return err
	}
	if !currentMatches {
		tempMatches, err := matches(temp)
		if err != nil {
			return err
		}
		if !tempMatches {
			return errors.New("SDK source compaction journal has no verified tail")
		}
		if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
			if _, sourceErr := os.Stat(path); sourceErr == nil {
				if err := os.Rename(path, backup); err != nil {
					return err
				}
			} else if !errors.Is(sourceErr, os.ErrNotExist) {
				return sourceErr
			}
		} else if err != nil {
			return err
		} else if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(temp, path); err != nil {
			return err
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return err
		}
	}
	cursor.Offset = 0
	cursor.CompactionPending = false
	cursor.CompactionTailSize = 0
	cursor.CompactionTailHMAC = ""
	if err := s.savePushCursor(runID, *cursor); err != nil {
		return err
	}
	for _, leftover := range []string{temp, backup} {
		if err := os.Remove(leftover); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return syncDirectory(filepath.Dir(path))
}

func (s *PushSource) loadPushCursor(runID string) (pushSourceCursor, error) {
	path := s.cursorPath(runID)
	checkpoint, hasCheckpoint, err := s.loadPushCheckpoint(runID)
	if err != nil {
		return pushSourceCursor{}, err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		if !hasCheckpoint {
			if err := s.discardOrphanCompactionLocked(runID); err != nil {
				return pushSourceCursor{}, err
			}
			return pushSourceCursor{}, nil
		}
		cursor := cursorFromCheckpoint(checkpoint)
		if err := s.recoverPushCompactionLocked(runID, &cursor); err != nil {
			return pushSourceCursor{}, err
		}
		if err := s.savePushCursor(runID, cursor); err != nil {
			return pushSourceCursor{}, err
		}
		return cursor, nil
	}
	if err != nil {
		return pushSourceCursor{}, err
	}
	data := []byte(nil)
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 || info.Size() > 1<<20 {
		err = errors.New("invalid SDK transcript cursor file")
	} else {
		data, err = os.ReadFile(path)
	}
	var cursor pushSourceCursor
	valid := err == nil && json.Unmarshal(data, &cursor) == nil && cursor.Epoch != 0 && cursor.Offset >= 0 && len(cursor.ReplayDigests) <= pushReplayIndexWindow && validReplayDigests(cursor.ReplayDigests) && cursor.CompactionTailSize >= 0
	if !valid {
		if !hasCheckpoint {
			return pushSourceCursor{}, errors.New("SDK transcript cursor is corrupt and has no durable high-water checkpoint; preserving source")
		}
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return pushSourceCursor{}, fmt.Errorf("remove corrupt SDK transcript cursor: %w", removeErr)
		}
		if syncErr := syncDirectory(filepath.Dir(path)); syncErr != nil {
			return pushSourceCursor{}, fmt.Errorf("sync corrupt SDK transcript cursor removal: %w", syncErr)
		}
		s.backlog.RecordDrop("corrupt_sdk_cursor")
		cursor = cursorFromCheckpoint(checkpoint)
	} else if hasCheckpoint {
		replayDigests := cursor.ReplayDigests
		cursor = cursorFromCheckpoint(checkpoint)
		cursor.ReplayDigests = replayDigests
	}
	if err := s.recoverPushCompactionLocked(runID, &cursor); err != nil {
		return pushSourceCursor{}, err
	}
	if !valid {
		if err := s.savePushCursor(runID, cursor); err != nil {
			return pushSourceCursor{}, err
		}
	}
	return cursor, nil
}

func (s *PushSource) discardOrphanCompactionLocked(runID string) error {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	backup, temp := path+".compact.bak", path+".compact.tmp"
	if _, err := os.Stat(backup); err == nil {
		return errors.New("SDK transcript cursor is missing or corrupt during source compaction; preserving source files")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, sourceErr := os.Stat(path); errors.Is(sourceErr, os.ErrNotExist) {
		if _, tempErr := os.Stat(temp); tempErr == nil {
			return errors.New("SDK transcript source missing during incomplete compaction; preserving temp file")
		} else if !errors.Is(tempErr, os.ErrNotExist) {
			return tempErr
		}
	} else if sourceErr != nil {
		return sourceErr
	}
	if err := os.Remove(temp); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDirectory(filepath.Dir(path))
}

func (s *PushSource) commitCursorIfCurrent(runID string, expected pushSourceCursor, update func(*pushSourceCursor) error) error {
	latest, err := s.loadPushCursor(runID)
	if err != nil {
		return err
	}
	if latest.Epoch != expected.Epoch || latest.Offset != expected.Offset || latest.NextChunkSeq != expected.NextChunkSeq {
		return errors.New("SDK transcript cursor changed during processing")
	}
	if err := update(&latest); err != nil {
		return err
	}
	return s.savePushCursor(runID, latest)
}

func validReplayDigests(digests map[uint64]string) bool {
	for sequence, digest := range digests {
		decoded, err := hex.DecodeString(digest)
		if sequence == 0 || err != nil || len(decoded) != sha256.Size {
			return false
		}
	}
	return true
}

func (s *PushSource) savePushCursor(runID string, cursor pushSourceCursor) error {
	trimPushReplayDigests(cursor.ReplayDigests)
	return writePushCursorFiles(filepath.Join(s.backlog.dir, "sdk"), runID, cursor)
}

// readPushLine bounds allocations even if the spool was modified outside the
// runtime. An overlong line is discarded through its newline and returned as
// invalid JSON for quarantine by the caller.
func readPushLine(reader *bufio.Reader, max int) ([]byte, int, error) {
	var line []byte
	total := 0
	tooLong := false
	for {
		part, err := reader.ReadSlice('\n')
		total += len(part)
		if !tooLong {
			if len(line)+len(part) > max {
				line = nil
				tooLong = true
			} else {
				line = append(line, part...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if tooLong {
			return []byte("!overlong-source-record!"), total, err
		}
		if err != nil && len(line) == 0 {
			return nil, total, err
		}
		return line, total, err
	}
}

func (s *PushSource) repairTornTailLocked(runID string) error {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return err
	}
	var last [1]byte
	if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
		return err
	}
	if last[0] == '\n' {
		return nil
	}
	buf := make([]byte, 64<<10)
	position := info.Size()
	truncateAt := int64(0)
	for position > 0 {
		n := int64(len(buf))
		if position < n {
			n = position
		}
		position -= n
		if _, err := file.ReadAt(buf[:n], position); err != nil {
			return err
		}
		if i := strings.LastIndexByte(string(buf[:n]), '\n'); i >= 0 {
			truncateAt = position + int64(i) + 1
			break
		}
	}
	if err := file.Truncate(truncateAt); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	s.backlog.RecordDrop("torn_source_record")
	return nil
}

func findPushRecord(path string, sequence uint64) (json.RawMessage, bool, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64<<10), keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
	for scanner.Scan() {
		var entry pushSourceEntry
		if json.Unmarshal(scanner.Bytes(), &entry) != nil {
			continue
		}
		var record struct {
			RecordSeq uint64 `json:"record_seq"`
		}
		if json.Unmarshal(entry.Record, &record) == nil && record.RecordSeq == sequence {
			return append(json.RawMessage(nil), entry.Record...), true, nil
		}
	}
	return nil, false, scanner.Err()
}

func lastPushRecordSeq(path string) (uint64, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return 0, err
	}
	position := info.Size()
	buffer := make([]byte, 64<<10)
	for position > 0 {
		n := int64(len(buffer))
		if position < n {
			n = position
		}
		position -= n
		if _, err := file.ReadAt(buffer[:n], position); err != nil {
			return 0, err
		}
		if i := strings.LastIndexByte(string(buffer[:n]), '\n'); i >= 0 {
			lineStart := position + int64(i) + 1
			if lineStart == info.Size() { // file ends in newline; find the previous line
				if lineStart <= 1 {
					return 0, nil
				}
				position = lineStart - 1
				continue
			}
			line := make([]byte, info.Size()-lineStart)
			if len(line) > keiruntime.MaxTranscriptSocketRequestBytes+(64<<10) {
				return 0, errors.New("last SDK source record exceeds bound")
			}
			if _, err := file.ReadAt(line, lineStart); err != nil {
				return 0, err
			}
			var entry pushSourceEntry
			if json.Unmarshal(line, &entry) != nil {
				position = lineStart - 1
				continue
			}
			var record struct {
				RecordSeq uint64 `json:"record_seq"`
			}
			if json.Unmarshal(entry.Record, &record) != nil || record.RecordSeq == 0 {
				position = lineStart - 1
				continue
			}
			return record.RecordSeq, nil
		}
	}
	var entry pushSourceEntry
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	if json.Unmarshal(data, &entry) != nil {
		return 0, nil
	}
	var record struct {
		RecordSeq uint64 `json:"record_seq"`
	}
	if json.Unmarshal(entry.Record, &record) != nil || record.RecordSeq == 0 {
		return 0, nil
	}
	return record.RecordSeq, nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *PushSource) syncSDKDir() error {
	dir, err := os.Open(filepath.Join(s.backlog.dir, "sdk"))
	if err != nil {
		return fmt.Errorf("open SDK source directory: %w", err)
	}
	defer dir.Close()
	return dir.Sync()
}

func (s *PushSource) deleteClosedSource(runID string) error {
	cursor, err := s.loadPushCursor(runID)
	if err != nil {
		return err
	}
	if !cursor.Closed || (cursor.LastTailRecordSeq < cursor.LastAcceptedRecordSeq && cursor.LastSealedRecordSeq < cursor.LastAcceptedRecordSeq) {
		return errors.New("cannot delete SDK transcript source before close and sealed coverage")
	}
	cursor.Offset = 0
	cursor.ReplayDigests = nil
	cursor.LastSealedRecordSeq = cursor.LastAcceptedRecordSeq
	cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
	cursor.LastRecordAt = time.Time{}
	cursor.CanonicalWaitStartedAt = time.Time{}
	cursor.CanonicalWaitAttempts = 0
	cursor.IdleRetiring = false
	cursor.CompactionPending = false
	cursor.CompactionTailSize = 0
	cursor.CompactionTailHMAC = ""
	if err := s.savePushCursor(runID, cursor); err != nil {
		return err
	}
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	for _, candidate := range []string{path, path + ".compact.tmp", path + ".compact.bak"} {
		if err := os.Remove(candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return s.syncSDKDir()
}
