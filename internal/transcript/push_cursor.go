package transcript

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
}

type pushSourceWindow struct {
	Entries       []pushSourceEntry
	RecordOffsets []int64
	EndOffset     int64
	More          bool
	TornTail      bool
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
		return pushSourceCursor{}, errors.New("invalid durable SDK transcript cursor")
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

func (s *PushSource) readPushWindow(runID string, cursor pushSourceCursor) (pushSourceWindow, error) {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	file, err := os.Open(path)
	if err != nil {
		return pushSourceWindow{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return pushSourceWindow{}, err
	}
	if cursor.Offset > info.Size() {
		return pushSourceWindow{}, errors.New("SDK transcript cursor is beyond source file")
	}
	if _, err := file.Seek(cursor.Offset, io.SeekStart); err != nil {
		return pushSourceWindow{}, err
	}
	reader := bufio.NewReaderSize(file, 64<<10)
	window := pushSourceWindow{EndOffset: cursor.Offset}
	usedBytes := 0
	for len(window.Entries) < MaxChunkRecords {
		line, lineBytes, err := readPushLine(reader, keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
		if len(line) == 0 && err == io.EOF {
			break
		}
		if err == io.EOF && (len(line) == 0 || line[len(line)-1] != '\n') {
			window.TornTail = true
			break
		}
		if err != nil && err != io.EOF {
			return pushSourceWindow{}, err
		}
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		if usedBytes+lineBytes > MaxChunkBytes && len(window.Entries) > 0 {
			window.More = true
			break
		}
		window.EndOffset += int64(lineBytes)
		usedBytes += lineBytes
		var entry pushSourceEntry
		if !json.Valid(line) || json.Unmarshal(line, &entry) != nil || entry.Epoch == 0 || len(entry.Record) == 0 || !json.Valid(entry.Record) {
			s.backlog.RecordDrop("malformed_source_record")
			if err == io.EOF {
				break
			}
			continue
		}
		window.Entries = append(window.Entries, entry)
		window.RecordOffsets = append(window.RecordOffsets, window.EndOffset)
		if err == io.EOF {
			break
		}
	}
	if !window.More && window.EndOffset < info.Size() {
		window.More = true
	}
	return window, nil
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
