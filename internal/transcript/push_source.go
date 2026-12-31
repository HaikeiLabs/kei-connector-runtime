package transcript

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/HaikeiLabs/kei-connector-runtime/transcripts"
)

// PushSource stores SDK records as a replayable JSONL file source. Files are
// deliberately retained until the ordinary source cursor/sealer owns cleanup.
type PushSource struct {
	backlog     *DurableBacklog
	coordinator *keiruntime.TranscriptCaptureCoordinator
	replayKey   []byte
	mu          sync.Mutex
}

type pushSourceEntry struct {
	Epoch      uint64          `json:"epoch"`
	Record     json.RawMessage `json:"record"`
	Redactions map[string]int  `json:"redactions,omitempty"`
}

type pushRequest struct {
	RunID         string            `json:"run_id"`
	Records       []json.RawMessage `json:"records"`
	Redactions    []map[string]int  `json:"redactions,omitempty"`
	SessionClosed bool              `json:"session_closed,omitempty"`
}

// SetCaptureCoordinator makes socket admissions share the heartbeat's epoch
// lease. It must be set before the source is exposed to the local socket.
func (s *PushSource) SetCaptureCoordinator(coordinator *keiruntime.TranscriptCaptureCoordinator) {
	s.coordinator = coordinator
}

func pushPermanent(status int, code, message string) error {
	return &keiruntime.TranscriptPushError{Status: status, Code: code, Message: message}
}

func pushRetryable(_ error) error {
	return &keiruntime.TranscriptPushError{Status: http.StatusServiceUnavailable, Code: "transcript_spool_unavailable", Message: "transcript spool append failed", Retryable: true}
}

func pushCaptureUnavailable() error {
	return &keiruntime.TranscriptPushError{Status: http.StatusServiceUnavailable, Code: "transcript_capture_unavailable", Message: "transcript capture configuration is temporarily unavailable", Retryable: true}
}

func classifyCaptureError(err error) error {
	var typed *keiruntime.TranscriptPushError
	if errors.As(err, &typed) {
		return typed
	}
	switch {
	case errors.Is(err, keiruntime.ErrTranscriptCaptureDisabled):
		return pushPermanent(http.StatusConflict, "transcript_capture_disabled", "transcript capture is not enabled")
	case errors.Is(err, keiruntime.ErrTranscriptCaptureStale), errors.Is(err, keiruntime.ErrTranscriptCaptureUnavailable), errors.Is(err, keiruntime.ErrTranscriptCaptureLeaseLimit):
		return pushCaptureUnavailable()
	default:
		return pushRetryable(err)
	}
}

func (s *PushSource) RedactTranscript(_ context.Context, payload []byte) ([]byte, string, error) {
	var request pushRequest
	if err := json.Unmarshal(payload, &request); err != nil || request.RunID == "" || (len(request.Records) == 0 && !request.SessionClosed) {
		return nil, "", pushPermanent(http.StatusBadRequest, "invalid_transcript_request", "transcript push payload is invalid")
	}
	var out pushRequest
	out.RunID = request.RunID
	out.SessionClosed = request.SessionClosed
	out.Records = make([]json.RawMessage, 0, len(request.Records))
	out.Redactions = make([]map[string]int, 0, len(request.Records))
	for _, record := range request.Records {
		redacted := transcripts.RedactTranscript(record)
		if redacted.RuntimeTokenLeak || !json.Valid(redacted.Content) {
			return nil, "", pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "transcript record failed redaction validation")
		}
		out.Records = append(out.Records, redacted.Content)
		out.Redactions = append(out.Redactions, redacted.Counts)
	}
	encoded, err := json.Marshal(out)
	if err != nil {
		return nil, "", err
	}
	return encoded, "kei-transcript-redactor/v1", nil
}

func (s *PushSource) AppendTranscriptCapture(ctx context.Context, captured []byte) error {
	var capture keiruntime.TranscriptCaptureRecord
	if err := json.Unmarshal(captured, &capture); err != nil || capture.Schema != keiruntime.TranscriptCaptureRecordSchema || capture.Epoch == 0 || capture.RedactionVersion == "" || !json.Valid(capture.Payload) {
		return pushPermanent(http.StatusBadRequest, "invalid_transcript_capture", "transcript capture record is invalid")
	}
	var request pushRequest
	if err := json.Unmarshal(capture.Payload, &request); err != nil || (len(request.Records) == 0 && !request.SessionClosed) || len(request.Redactions) != len(request.Records) {
		return pushPermanent(http.StatusBadRequest, "invalid_transcript_capture", "redacted transcript capture payload is invalid")
	}
	for _, counts := range request.Redactions {
		for reason, count := range counts {
			if reason == "" || count < 0 {
				return pushPermanent(http.StatusBadRequest, "invalid_transcript_capture", "transcript redaction metadata is invalid")
			}
		}
	}
	return s.appendRedactedRecords(ctx, request.RunID, request.Records, request.Redactions, capture.Epoch, request.SessionClosed)
}

func validatePushRecord(raw json.RawMessage, runID string) (Record, error) {
	var record Record
	if len(raw) == 0 || len(raw) > keiruntime.MaxTranscriptSocketRequestBytes || !json.Valid(raw) {
		return record, errors.New("transcript record is not bounded valid JSON")
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		return Record{}, err
	}
	trace, err := recordTrace(record)
	if err != nil || trace.AgentRunID != runID {
		return Record{}, errors.New("transcript record run ID is invalid or mismatched")
	}
	var traceRef traceref.TraceRef
	if err := json.Unmarshal(record.Trace, &traceRef); err != nil || traceRef.Validate() != nil {
		return Record{}, errors.New("transcript record trace is invalid")
	}
	if record.V != 1 || record.RecordSeq == 0 || !json.Valid(record.Native) || record.HarnessKind == "" || record.Role == "" || record.Kind == "" {
		return Record{}, errors.New("transcript record envelope is incomplete")
	}
	if record.SourceID != "" && record.SourceID != "sdk:"+runID {
		return Record{}, errors.New("transcript record source ID is mismatched")
	}
	if record.ObservedAt != nil {
		if _, err := time.Parse(time.RFC3339Nano, *record.ObservedAt); err != nil {
			return Record{}, errors.New("transcript record observed_at is invalid")
		}
	}
	if recordInputBound(record) > MaxRecordInputBytes {
		return Record{}, errors.New("transcript record exceeds its envelope bound")
	}
	return record, nil
}

func NewPushSource(backlog *DurableBacklog) (*PushSource, error) {
	if backlog == nil {
		return nil, errors.New("transcript push source requires durable backlog")
	}
	sdkDir := filepath.Join(backlog.dir, "sdk")
	if err := os.MkdirAll(sdkDir, 0700); err != nil {
		return nil, err
	}
	key, err := openPushReplayKey(sdkDir)
	if err != nil {
		return nil, err
	}
	source := &PushSource{backlog: backlog, replayKey: key}
	if err := source.recoverSDKCursorJournals(); err != nil {
		return nil, err
	}
	return source, nil
}

func (s *PushSource) recoverSDKCursorJournals() error {
	dir := filepath.Join(s.backlog.dir, "sdk")
	files, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		runID := strings.TrimSuffix(file.Name(), ".jsonl")
		s.mu.Lock()
		repairErr := s.repairTornTailLocked(runID)
		s.mu.Unlock()
		if repairErr != nil {
			return fmt.Errorf("repair torn SDK transcript source at startup: %w", repairErr)
		}
	}
	seen := make(map[string]struct{})
	for _, file := range files {
		name := file.Name()
		var runID string
		switch {
		case strings.HasSuffix(name, ".jsonl"):
			runID = strings.TrimSuffix(name, ".jsonl")
		case strings.HasSuffix(name, ".cursor.json"):
			runID = strings.TrimSuffix(name, ".cursor.json")
		case strings.HasSuffix(name, ".checkpoint.json"):
			runID = strings.TrimSuffix(name, ".checkpoint.json")
		default:
			continue
		}
		if runID == "" {
			continue
		}
		if _, exists := seen[runID]; exists {
			continue
		}
		seen[runID] = struct{}{}
		s.mu.Lock()
		_, err := s.loadPushCursor(runID)
		s.mu.Unlock()
		if err != nil {
			// Keep recovery failures scoped to this run. The durable backlog and
			// other SDK runs remain available; a disable/purge fence can still
			// remove this run's plaintext without trusting its cursor metadata.
			continue
		}
	}
	return nil
}

func (s *PushSource) AppendTranscriptRecords(ctx context.Context, runID string, records []json.RawMessage) error {
	return s.PushTranscriptSession(ctx, runID, records, false)
}

// PushTranscriptSession appends a final batch and optionally records the SDK's
// close signal. Duplicate record_seq values already on disk are ignored.
func (s *PushSource) PushTranscriptSession(ctx context.Context, runID string, records []json.RawMessage, closed bool) error {
	if s.coordinator == nil {
		return pushRetryable(errors.New("transcript capture coordinator unavailable"))
	}
	parsedRunID, err := uuid.Parse(runID)
	if err != nil || parsedRunID.String() != runID || (len(records) == 0 && !closed) {
		return pushPermanent(http.StatusBadRequest, "invalid_transcript_request", "canonical run ID and records are required")
	}
	if len(records) > MaxChunkRecords {
		return pushPermanent(http.StatusBadRequest, "transcript_record_limit_exceeded", fmt.Sprintf("transcript request exceeds %d records", MaxChunkRecords))
	}
	var lastSeq uint64
	for _, record := range records {
		parsed, err := validatePushRecord(record, runID)
		if err != nil || parsed.RecordSeq <= lastSeq {
			return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "records must be valid, ordered, and belong to agent_run_id")
		}
		lastSeq = parsed.RecordSeq
	}
	if len(records) == 0 {
		admission, err := s.coordinator.AdmitSession()
		if err != nil {
			return classifyCaptureError(err)
		}
		return s.coordinator.CommitCapture(admission.Epoch, func() error { return s.closeSourceLocked(runID, admission.Epoch) })
	}
	admission, err := s.coordinator.AdmitSession()
	if err != nil {
		return classifyCaptureError(err)
	}
	payload, err := json.Marshal(pushRequest{RunID: runID, Records: records, SessionClosed: closed})
	if err != nil {
		return pushRetryable(err)
	}
	if err := s.coordinator.Capture(ctx, admission, payload, s, s); err != nil {
		return classifyCaptureError(err)
	}
	return nil
}

func (s *PushSource) appendRedactedRecords(ctx context.Context, runID string, records []json.RawMessage, redactions []map[string]int, epoch uint64, closed bool) error {
	if err := ctx.Err(); err != nil {
		return pushRetryable(err)
	}
	parsedRunID, err := uuid.Parse(runID)
	if err != nil || parsedRunID.String() != runID || epoch == 0 {
		return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "canonical run ID and capture epoch are required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor, err := s.loadPushCursor(runID)
	if err != nil {
		return pushRetryable(err)
	}
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	if cursor.Epoch != 0 && cursor.Epoch != epoch && cursor.Closed && !cursor.IdleClosed && len(records) > 0 {
		return pushPermanent(http.StatusConflict, "transcript_session_closed", "transcript session is already closed")
	}
	if cursor.Epoch != 0 && cursor.Epoch != epoch {
		_, statErr := os.Stat(path)
		noSource := errors.Is(statErr, os.ErrNotExist)
		if !noSource && statErr != nil {
			return pushRetryable(statErr)
		}
		if noSource && (!cursor.Closed || cursor.IdleClosed) {
			cursor.Epoch = epoch
			cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
			cursor.CanonicalWaitStartedAt = time.Time{}
			cursor.CanonicalWaitAttempts = 0
			cursor.IdleRetiring = false
		} else {
			return pushPermanent(http.StatusConflict, "transcript_capture_epoch_stale", "transcript capture epoch is stale")
		}
	}
	if cursor.IdleRetiring && len(records) > 0 {
		return pushRetryable(errors.New("transcript session is being durably retired; retry after finalization"))
	}
	if cursor.Closed && len(records) > 0 {
		hasNewRecords := false
		for _, raw := range records {
			var record struct {
				RecordSeq uint64 `json:"record_seq"`
			}
			if json.Unmarshal(raw, &record) != nil {
				return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "redacted transcript record is invalid or mismatched")
			}
			if record.RecordSeq > cursor.LastAcceptedRecordSeq {
				hasNewRecords = true
				if !cursor.IdleClosed {
					return pushPermanent(http.StatusConflict, "transcript_session_closed", "transcript session is already closed")
				}
			}
		}
		if hasNewRecords {
			cursor.Closed = false
			cursor.IdleClosed = false
			cursor.IdleRetiring = false
			cursor.Offset = 0
			cursor.LastTailRecordSeq = 0
			cursor.LastTailUploadAt = time.Time{}
		}
	}
	cursor.Epoch = epoch
	if err := s.repairTornTailLocked(runID); err != nil {
		return pushRetryable(err)
	}
	lastSeq, err := lastPushRecordSeq(path)
	if err != nil {
		return pushRetryable(err)
	}
	if lastSeq > cursor.LastAcceptedRecordSeq {
		cursor.LastAcceptedRecordSeq = lastSeq
	}
	if cursor.ReplayDigests == nil {
		cursor.ReplayDigests = make(map[uint64]string)
	}
	var encoded strings.Builder
	accepted := cursor.LastAcceptedRecordSeq
	sequenceConflict := false
	for i, record := range records {
		parsed, err := validatePushRecord(record, runID)
		if err != nil {
			return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "redacted transcript record is invalid or mismatched")
		}
		if parsed.RecordSeq <= accepted {
			if expected, ok := cursor.ReplayDigests[parsed.RecordSeq]; ok {
				if expected != s.replayFingerprint(record) {
					sequenceConflict = true
				}
				continue
			}
			stored, found, err := findPushRecord(path, parsed.RecordSeq)
			if err != nil {
				return pushRetryable(err)
			}
			if !found || !bytes.Equal(stored, record) {
				sequenceConflict = true // missing from both source and bounded replay window.
			}
			continue
		}
		var counts map[string]int
		if len(redactions) == len(records) {
			counts = redactions[i]
		}
		entry, err := json.Marshal(pushSourceEntry{Epoch: epoch, Record: record, Redactions: counts})
		if err != nil {
			return pushRetryable(err)
		}
		encoded.Write(entry)
		encoded.WriteByte('\n')
		accepted = parsed.RecordSeq
		cursor.ReplayDigests[parsed.RecordSeq] = s.replayFingerprint(record)
		trimPushReplayDigests(cursor.ReplayDigests)
	}
	b := s.backlog
	b.mu.Lock()
	defer b.mu.Unlock()
	if encoded.Len() > 0 {
		cursor.LastAcceptedRecordSeq = accepted
		cursor.LastRecordAt = time.Now().UTC()
		cursorBytes, err := json.Marshal(cursor)
		if err != nil {
			return pushRetryable(err)
		}
		checkpointBytes, err := json.Marshal(checkpointFromCursor(cursor))
		if err != nil {
			return pushRetryable(err)
		}
		_, total, err := b.entriesLocked()
		if err != nil {
			return pushRetryable(err)
		}
		spoolBytes, err := b.sdkSpoolBytesLocked()
		if err != nil {
			return pushRetryable(err)
		}
		// savePushCursor stages checkpoint and cursor replacements atomically;
		// reserve both full file sizes so transient disk usage stays bounded too.
		if total+spoolBytes+int64(encoded.Len()+len(cursorBytes)+len(checkpointBytes)) > b.capBytes {
			return pushRetryable(errors.New("transcript backlog cap exceeded"))
		}
		file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return pushRetryable(err)
		}
		if err := file.Chmod(0600); err != nil {
			file.Close()
			return pushRetryable(err)
		}
		writer := bufio.NewWriter(file)
		if _, err := writer.WriteString(encoded.String()); err != nil {
			file.Close()
			return pushRetryable(err)
		}
		if err := writer.Flush(); err != nil {
			file.Close()
			return pushRetryable(err)
		}
		if err := file.Sync(); err != nil {
			file.Close()
			return pushRetryable(err)
		}
		if err := file.Close(); err != nil {
			return pushRetryable(err)
		}
	}
	if closed {
		cursor.Closed = true
		cursor.IdleClosed = false
	}
	if err := s.savePushCursor(runID, cursor); err != nil {
		return pushRetryable(err)
	}
	if err := ctx.Err(); err != nil {
		return pushRetryable(fmt.Errorf("transcript source durably appended: %w", err))
	}
	if sequenceConflict {
		// The request has no per-record acknowledgement. Preserve valid newer
		// records durably, then return a permanent conflict for the ambiguous batch.
		return pushPermanent(http.StatusConflict, "transcript_record_conflict", "record_seq was reused or replayed outside the verification window")
	}
	return nil
}

func (s *PushSource) closeSourceLocked(runID string, epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.repairTornTailLocked(runID); err != nil {
		return pushRetryable(err)
	}
	cursor, err := s.loadPushCursor(runID)
	if err != nil {
		return pushRetryable(err)
	}
	if cursor.Epoch != 0 && cursor.Epoch != epoch {
		if cursor.Closed && !cursor.IdleClosed {
			return pushPermanent(http.StatusConflict, "transcript_session_closed", "transcript session is already closed")
		}
		path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
		_, statErr := os.Stat(path)
		if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
			return pushRetryable(statErr)
		}
		if errors.Is(statErr, os.ErrNotExist) && (!cursor.Closed || cursor.IdleClosed) {
			cursor.Epoch = epoch
			cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
			cursor.CanonicalWaitStartedAt = time.Time{}
			cursor.CanonicalWaitAttempts = 0
			cursor.IdleRetiring = false
		} else {
			return pushPermanent(http.StatusConflict, "transcript_capture_epoch_stale", "transcript capture epoch is stale")
		}
	}
	cursor.Epoch, cursor.Closed, cursor.IdleClosed = epoch, true, false
	if err := s.savePushCursor(runID, cursor); err != nil {
		return pushRetryable(err)
	}
	return nil
}

// PushPipeline supplies the existing identity, policy and C8b dependencies.
// Missing or stale dependencies fail closed before any plaintext is chunked.
type PushPipeline struct {
	Settings   func() EffectiveSettings
	Canonical  CanonicalSession
	Sealer     Sealer
	Binding    seal.Binding
	Recipients []seal.RecipientPublicKey
	Now        func() time.Time
}

type CanonicalTraceResolver interface {
	ResolveCanonicalTrace(context.Context, traceref.TraceRef) (traceref.TraceRef, bool, error)
}

// ReadPushSource replays records from the durable file source without changing
// its bytes, so a restart with a lost cursor produces the same input chunks.
// PendingRunIDs returns the bounded set of SDK spool run IDs in stable order.
func (s *PushSource) PendingRunIDs() ([]string, error) {
	files, err := os.ReadDir(filepath.Join(s.backlog.dir, "sdk"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	type pendingRun struct {
		id       string
		priority int
	}
	var pending []pendingRun
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		name := strings.TrimSuffix(file.Name(), ".jsonl")
		id, err := uuid.Parse(name)
		if err != nil || id.String() != name {
			return nil, errors.New("invalid SDK transcript spool filename")
		}
		priority := 1 // active/open tails follow close and retirement work.
		if cursor, err := s.loadPushCursor(name); err == nil && (cursor.Closed || cursor.IdleRetiring) {
			priority = 0
		}
		pending = append(pending, pendingRun{id: name, priority: priority})
	}
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].priority != pending[j].priority {
			return pending[i].priority < pending[j].priority
		}
		return pending[i].id < pending[j].id
	})
	runs := make([]string, len(pending))
	for i := range pending {
		runs[i] = pending[i].id
	}
	return runs, nil
}

func (s *PushSource) ReadPushSource(runID string) ([]json.RawMessage, error) {
	entries, err := s.ReadPushSourceEntries(runID)
	if err != nil {
		return nil, err
	}
	records := make([]json.RawMessage, len(entries))
	for i := range entries {
		records[i] = append(json.RawMessage(nil), entries[i].Record...)
	}
	return records, nil
}

func (s *PushSource) ReadPushSourceEntries(runID string) ([]pushSourceEntry, error) {
	parsedRunID, err := uuid.Parse(runID)
	if err != nil || parsedRunID.String() != runID {
		return nil, errors.New("canonical SDK run ID is required")
	}
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var entries []pushSourceEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 2<<20)
	for scanner.Scan() {
		line := append(json.RawMessage(nil), scanner.Bytes()...)
		var entry pushSourceEntry
		if !json.Valid(line) || json.Unmarshal(line, &entry) != nil || entry.Epoch == 0 || len(entry.Record) == 0 || !json.Valid(entry.Record) {
			return nil, errors.New("invalid entry in transcript push source")
		}
		entries = append(entries, entry)
	}
	return entries, scanner.Err()
}
