package transcripts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// SourceCursor is source-local progress. File sources use Offset; OpenCode
// uses MessageID. SourceID fences either position from another source.
type SourceCursor struct {
	SourceID            string `json:"source_id"`
	FileIdentity        string `json:"file_identity,omitempty"`
	Offset              int64  `json:"offset,omitempty"`
	BoundaryFingerprint string `json:"boundary_fingerprint,omitempty"`
	MessageID           string `json:"message_id,omitempty"`
	NextRecordSeq       uint64 `json:"next_record_seq,omitempty"`
	NextChunkSeq        uint64 `json:"next_chunk_seq,omitempty"`
	LastSealedRecordSeq uint64 `json:"last_sealed_record_seq,omitempty"`
}

// NativeRecord is one complete source record, with the source's byte range
// retained so a cursor advances only after the record has been consumed.
type NativeRecord struct {
	Raw            json.RawMessage
	MessageID      string
	EndOffset      int64
	TruncatedBytes int64
}

// SourceBatch is a loss-tolerant read. A missing or invalid cursor causes a
// reread from the beginning under the same stable SourceID.
type SourceBatch struct {
	SourceID string
	Records  []NativeRecord
	Cursor   SourceCursor
}

// Source reads new native records for one known harness session. It never
// discovers sessions; the caller must supply a session already observed by Kei.
type Source interface {
	Harness() string
	Read(context.Context, SourceCursor) (SourceBatch, error)
}

// SourceConfig binds an existing public locator to a known session.
type SourceConfig struct {
	Locator   Locator
	SessionID string
}

// NewClaudeSource creates a source for one known Claude Code session.
func NewClaudeSource(locator Locator, sessionID string) (Source, error) {
	return NewSource("claude", SourceConfig{Locator: locator, SessionID: sessionID})
}

// NewCodexSource creates a source for one known Codex session.
func NewCodexSource(locator Locator, sessionID string) (Source, error) {
	return NewSource("codex", SourceConfig{Locator: locator, SessionID: sessionID})
}

// NewOpenCodeSource creates a source for one known OpenCode session.
func NewOpenCodeSource(locator Locator, sessionID string) (Source, error) {
	return NewSource("opencode", SourceConfig{Locator: locator, SessionID: sessionID})
}

// NewPiSource creates a source for the exact Pi session file reported by a
// session already observed by Kei. It does not search for Pi sessions.
func NewPiSource(sessionFilePath, sessionID string) (Source, error) {
	if !filepath.IsAbs(sessionFilePath) {
		return nil, errors.New("Pi transcript source requires an absolute session file path")
	}
	return NewSource("pi", SourceConfig{Locator: piFileLocator{path: sessionFilePath}, SessionID: sessionID})
}

type piFileLocator struct{ path string }

func (piFileLocator) Kind() string { return "pi" }
func (l piFileLocator) Locate(_ context.Context, sessionID string) (string, error) {
	if sessionID == "" {
		return "", errors.New("Pi transcript source requires a known session ID")
	}
	return l.path, nil
}

// NewSource returns an adapter for a supported public transcript locator.
func NewSource(kind string, config SourceConfig) (Source, error) {
	if config.Locator == nil {
		return nil, errors.New("transcript source requires a locator")
	}
	if config.Locator.Kind() != kind {
		return nil, fmt.Errorf("transcript source %q received %q locator", kind, config.Locator.Kind())
	}
	if config.SessionID == "" {
		return nil, errors.New("transcript source requires a known session ID")
	}
	switch kind {
	case "claude", "codex", "pi":
		return fileSource{kind: kind, config: config}, nil
	case "opencode":
		return openCodeSource{config: config}, nil
	default:
		return nil, fmt.Errorf("unsupported transcript source %q", kind)
	}
}

const maxNativeRecordBytes = 2 * 1024 * 1024
const fileBoundaryBytes = 4096

type fileSource struct {
	kind   string
	config SourceConfig
}

func (s fileSource) Harness() string { return canonicalHarness(s.kind) }
func (s fileSource) Read(ctx context.Context, prior SourceCursor) (SourceBatch, error) {
	path, err := s.config.Locator.Locate(ctx, s.config.SessionID)
	if err != nil {
		return SourceBatch{}, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return SourceBatch{}, fmt.Errorf("stat %s transcript: %w", s.kind, err)
	}
	identity := fileSourceID(canonicalHarness(s.kind), path, info)
	id := identity
	offset := int64(0)
	if prior.FileIdentity == identity && prior.SourceID != "" && prior.SourceID != identity {
		// Keep the identity assigned when a same-inode truncation was first
		// observed; later reads must not flip back to the pre-rotation ID.
		id = prior.SourceID
	}
	if prior.SourceID == identity && prior.Offset > info.Size() {
		id = stableSourceID(canonicalHarness(s.kind), fmt.Sprintf("%s\x00truncated:%d:%d", identity, info.Size(), info.ModTime().UnixNano()))
	}
	if prior.SourceID == id && prior.Offset >= 0 && prior.Offset <= info.Size() {
		if prior.Offset == 0 {
			offset = 0
		} else if prior.BoundaryFingerprint == "" {
			id = stableSourceID(canonicalHarness(s.kind), fmt.Sprintf("%s\x00unverifiable:%d", identity, prior.Offset))
		} else {
			fingerprint, fingerprintErr := fileBoundaryFingerprint(path, prior.Offset)
			if fingerprintErr == nil && prior.BoundaryFingerprint == fingerprint {
				offset = prior.Offset
			} else {
				// An unverifiable boundary is no safer than a rewritten file:
				// use a fresh source identity and reread from the beginning.
				id = stableSourceID(canonicalHarness(s.kind), fmt.Sprintf("%s\x00rewritten:%d:%s", identity, prior.Offset, prior.BoundaryFingerprint))
			}
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return SourceBatch{}, fmt.Errorf("open %s transcript: %w", s.kind, err)
	}
	defer f.Close()
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return SourceBatch{}, fmt.Errorf("seek %s transcript: %w", s.kind, err)
	}
	reader := bufio.NewReader(f)
	pos := offset
	batch := SourceBatch{SourceID: id, Cursor: SourceCursor{SourceID: id, FileIdentity: identity, Offset: offset}}
	for {
		line, total, readErr := readBoundedLine(reader, maxNativeRecordBytes)
		end := pos + total
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		trimmed := bytesTrimSpace(line)
		if len(trimmed) != 0 {
			var raw json.RawMessage
			var truncated int64
			if total > maxNativeRecordBytes {
				truncated = total - maxNativeRecordBytes
				// A clipped JSON prefix is not necessarily valid JSON. Represent the
				// cut deterministically without retaining an unbounded source record.
				raw = json.RawMessage(`{"truncated":true}`)
			} else if !json.Valid(trimmed) {
				return SourceBatch{}, fmt.Errorf("decode %s transcript record at byte %d: invalid JSON", s.kind, pos)
			} else {
				raw = append(json.RawMessage(nil), trimmed...)
			}
			batch.Records = append(batch.Records, NativeRecord{Raw: raw, EndOffset: end, TruncatedBytes: truncated})
		}
		pos = end
		if readErr != nil {
			if readErr != io.EOF {
				return SourceBatch{}, fmt.Errorf("read %s transcript: %w", s.kind, readErr)
			}
			break
		}
	}
	batch.Cursor.Offset = pos
	batch.Cursor.BoundaryFingerprint, err = fileBoundaryFingerprint(path, pos)
	if err != nil {
		return SourceBatch{}, fmt.Errorf("fingerprint %s transcript boundary: %w", s.kind, err)
	}
	return batch, nil
}

type openCodeSource struct{ config SourceConfig }

func (openCodeSource) Harness() string { return "opencode" }
func (s openCodeSource) Read(ctx context.Context, prior SourceCursor) (SourceBatch, error) {
	path, err := s.config.Locator.Locate(ctx, s.config.SessionID)
	if err != nil {
		return SourceBatch{}, err
	}
	file, err := os.Open(path)
	if err != nil {
		return SourceBatch{}, fmt.Errorf("open OpenCode export: %w", err)
	}
	content, readErr := io.ReadAll(io.LimitReader(file, maxNativeRecordBytes+1))
	closeErr := file.Close()
	if readErr != nil {
		return SourceBatch{}, fmt.Errorf("read OpenCode export prefix: %w", readErr)
	}
	if closeErr != nil {
		return SourceBatch{}, fmt.Errorf("close OpenCode export: %w", closeErr)
	}
	var records []NativeRecord
	if len(content) <= maxNativeRecordBytes {
		records, err = openCodeRecords(content)
	} else {
		records, err = openCodeJSONLFile(path)
	}
	if err != nil {
		return SourceBatch{}, err
	}
	id := stableSourceID("opencode", s.config.SessionID)
	lastID := ""
	if prior.SourceID == id {
		lastID = prior.MessageID
	}
	batch := SourceBatch{SourceID: id, Cursor: SourceCursor{SourceID: id, MessageID: lastID}}
	seenCursor := lastID == ""
	for _, record := range records {
		raw := record.Raw
		var envelope struct {
			Info struct {
				ID string `json:"id"`
			} `json:"info"`
			ID string `json:"id"`
		}
		_ = json.Unmarshal(raw, &envelope)
		messageID := firstNonEmpty(envelope.Info.ID, envelope.ID, record.MessageID)
		if messageID == "" {
			return SourceBatch{}, errors.New("OpenCode transcript record has no message ID")
		}
		if !seenCursor {
			if messageID == lastID {
				seenCursor = true
			}
			continue
		}
		batch.Records = append(batch.Records, NativeRecord{Raw: raw, MessageID: messageID, TruncatedBytes: record.TruncatedBytes})
		batch.Cursor.MessageID = messageID
	}
	// If an old cursor is absent (for example after history compaction), reread
	// from the beginning. The stable source ID makes that replay idempotent.
	if !seenCursor && lastID != "" {
		return s.Read(ctx, SourceCursor{SourceID: id})
	}
	return batch, nil
}

func openCodeRecords(content []byte) ([]NativeRecord, error) {
	// The exported JSON-object form is decoded as one value. Reject it above
	// the shared record limit rather than materializing potentially huge nested
	// message values. JSONL records below are independently bounded.
	if len(bytesTrimSpace(content)) <= maxNativeRecordBytes {
		var exported map[string]json.RawMessage
		if json.Unmarshal(content, &exported) == nil {
			if messages, ok := exported["messages"]; ok {
				var records []json.RawMessage
				if err := json.Unmarshal(messages, &records); err != nil {
					return nil, fmt.Errorf("decode OpenCode export messages: %w", err)
				}
				bounded := make([]NativeRecord, 0, len(records))
				for _, raw := range records {
					if len(raw) > maxNativeRecordBytes {
						return nil, errors.New("OpenCode JSON export contains a message exceeding the 2 MiB record limit")
					}
					bounded = append(bounded, NativeRecord{Raw: raw})
				}
				return bounded, nil
			}
		}
	} else if trimmed := bytesTrimSpace(content); len(trimmed) > 0 && trimmed[0] == '{' && bytes.Contains(trimmed, []byte(`"messages"`)) {
		return nil, errors.New("OpenCode JSON export exceeds the 2 MiB safe parsing limit")
	}

	var records []NativeRecord
	for len(content) > 0 {
		lineEnd := bytes.IndexByte(content, '\n')
		lineBytes := len(content)
		if lineEnd >= 0 {
			lineBytes = lineEnd + 1
		}
		line := content[:lineBytes]
		content = content[lineBytes:]
		payload := line
		if len(payload) > 0 && payload[len(payload)-1] == '\n' {
			payload = payload[:len(payload)-1]
		}
		trimmed := bytesTrimSpace(payload)
		if len(trimmed) == 0 {
			continue
		}
		var raw json.RawMessage
		var truncated int64
		if lineBytes > maxNativeRecordBytes {
			truncated = int64(lineBytes - maxNativeRecordBytes)
			raw = json.RawMessage(`{"truncated":true}`)
		} else if !json.Valid(trimmed) {
			return nil, errors.New("decode OpenCode transcript record: invalid JSON")
		} else {
			raw = append(json.RawMessage(nil), trimmed...)
		}
		records = append(records, NativeRecord{Raw: raw, TruncatedBytes: truncated})
	}
	return records, nil
}

// openCodeJSONLFile streams large exports one bounded JSONL record at a time.
// Oversized records become the same deterministic marker used by file sources.
var openCodeInfoIDPattern = regexp.MustCompile(`"info"\s*:\s*\{[^}]*"id"\s*:\s*("(?:\\.|[^"\\])*")`)

func openCodeRecordID(prefix []byte) string {
	match := openCodeInfoIDPattern.FindSubmatch(prefix)
	if len(match) != 2 {
		return ""
	}
	var id string
	if err := json.Unmarshal(match[1], &id); err != nil {
		return ""
	}
	return id
}

func openCodeJSONLFile(path string) ([]NativeRecord, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open OpenCode JSONL export: %w", err)
	}
	defer file.Close()
	reader := bufio.NewReader(file)
	var records []NativeRecord
	for {
		line, total, readErr := readBoundedLine(reader, maxNativeRecordBytes)
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		trimmed := bytesTrimSpace(line)
		if len(trimmed) > 0 {
			var raw json.RawMessage
			var truncated int64
			if total > maxNativeRecordBytes {
				truncated = total - maxNativeRecordBytes
				raw = json.RawMessage(`{"truncated":true}`)
			} else if !json.Valid(trimmed) {
				return nil, errors.New("decode OpenCode transcript record: invalid JSON")
			} else {
				raw = append(json.RawMessage(nil), trimmed...)
			}
			messageID := ""
			if truncated > 0 {
				messageID = openCodeRecordID(line)
				if messageID == "" {
					return nil, errors.New("oversized OpenCode record has no readable message ID; refusing to advance its message cursor")
				}
			}
			records = append(records, NativeRecord{Raw: raw, MessageID: messageID, TruncatedBytes: truncated})
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("read OpenCode JSONL export: %w", readErr)
		}
	}
	return records, nil
}

func readBoundedLine(reader *bufio.Reader, limit int) ([]byte, int64, error) {
	initialCapacity := limit
	if initialCapacity > 64*1024 {
		initialCapacity = 64 * 1024
	}
	line := make([]byte, 0, initialCapacity)
	var total int64
	for {
		fragment, err := reader.ReadSlice('\n')
		total += int64(len(fragment))
		remaining := limit - len(line)
		if remaining > 0 {
			if len(fragment) > remaining {
				fragment = fragment[:remaining]
			}
			line = append(line, fragment...)
		}
		if err == nil || err == io.EOF {
			return line, total, err
		}
		if err != bufio.ErrBufferFull {
			return nil, total, err
		}
	}
}

func fileBoundaryFingerprint(path string, offset int64) (string, error) {
	if offset <= 0 {
		return "", nil
	}
	start := offset - fileBoundaryBytes
	if start < 0 {
		start = 0
	}
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer file.Close()
	if _, err := file.Seek(start, io.SeekStart); err != nil {
		return "", err
	}
	boundary := make([]byte, offset-start)
	if _, err := io.ReadFull(file, boundary); err != nil {
		return "", err
	}
	sum := sha256.Sum256(boundary)
	return hex.EncodeToString(sum[:]), nil
}

func fileSourceID(kind, path string, info os.FileInfo) string {
	identity := filepath.Clean(path)
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		identity += fmt.Sprintf("\x00%d:%d", stat.Dev, stat.Ino)
	} else {
		identity += fmt.Sprintf("\x00%d:%d", info.Size(), info.ModTime().UnixNano())
	}
	return stableSourceID(kind, identity)
}

func canonicalHarness(kind string) string {
	if kind == "claude" {
		return "claude_code"
	}
	return kind
}

func stableSourceID(kind, identity string) string {
	sum := sha256.Sum256([]byte(kind + "\x00" + identity))
	return "src_" + hex.EncodeToString(sum[:12])
}

func bytesTrimSpace(in []byte) []byte { return []byte(strings.TrimSpace(string(in))) }
