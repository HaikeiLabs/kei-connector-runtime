package transcript

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

// pushSourceCursor is the durable C8b cursor for one SDK source. Offset points
// at the first record not covered by a non-tail chunk; tail uploads never move
// it, so later tails are rebuilt from the same deterministic boundary.
type pushSourceCursor struct {
	Epoch                 uint64    `json:"epoch"`
	Offset                int64     `json:"offset"`
	LastAcceptedRecordSeq uint64    `json:"last_accepted_record_seq"`
	LastSealedRecordSeq   uint64    `json:"last_sealed_record_seq"`
	NextChunkSeq          uint64    `json:"next_chunk_seq"`
	LastTailRecordSeq     uint64    `json:"last_tail_record_seq"`
	LastTailUploadAt      time.Time `json:"last_tail_upload_at,omitempty"`
	LastRecordAt          time.Time `json:"last_record_at,omitempty"`
	Closed                bool      `json:"closed,omitempty"`
	IdleClosed            bool      `json:"idle_closed,omitempty"`
}

func (s *PushSource) cursorPath(runID string) string {
	return filepath.Join(s.backlog.dir, "sdk", runID+".cursor.json")
}

func (s *PushSource) loadPushCursor(runID string) (pushSourceCursor, error) {
	data, err := os.ReadFile(s.cursorPath(runID))
	if errors.Is(err, os.ErrNotExist) {
		return pushSourceCursor{}, nil
	}
	if err != nil {
		return pushSourceCursor{}, err
	}
	var cursor pushSourceCursor
	if err := json.Unmarshal(data, &cursor); err != nil || cursor.Epoch == 0 || cursor.Offset < 0 {
		path := s.cursorPath(runID)
		if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			return pushSourceCursor{}, fmt.Errorf("remove corrupt SDK transcript cursor: %w", removeErr)
		}
		if err := syncDirectory(filepath.Dir(path)); err != nil {
			return pushSourceCursor{}, fmt.Errorf("sync corrupt SDK transcript cursor removal: %w", err)
		}
		s.backlog.RecordDrop("corrupt_sdk_cursor")
		return pushSourceCursor{}, nil
	}
	return cursor, nil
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

func (s *PushSource) savePushCursor(runID string, cursor pushSourceCursor) error {
	data, err := json.Marshal(cursor)
	if err != nil {
		return err
	}
	dir := filepath.Dir(s.cursorPath(runID))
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
	if err := os.Rename(tmp, s.cursorPath(runID)); err != nil {
		return err
	}
	return syncDirectory(dir)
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
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return s.syncSDKDir()
}
