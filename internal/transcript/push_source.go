package transcript

import (
	"bufio"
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

func classifyCaptureError(err error) error {
	switch {
	case errors.Is(err, keiruntime.ErrTranscriptCaptureDisabled):
		return pushPermanent(http.StatusConflict, "transcript_capture_disabled", "transcript capture is not enabled")
	case errors.Is(err, keiruntime.ErrTranscriptCaptureStale):
		return pushPermanent(http.StatusConflict, "transcript_capture_epoch_stale", "transcript capture epoch is stale")
	default:
		return pushRetryable(err)
	}
}

func (s *PushSource) RedactTranscript(_ context.Context, payload []byte) ([]byte, string, error) {
	var request pushRequest
	if err := json.Unmarshal(payload, &request); err != nil || request.RunID == "" || (len(request.Records) == 0 && !request.SessionClosed) {
		return nil, "", errors.New("invalid SDK transcript push payload")
	}
	var out pushRequest
	out.RunID = request.RunID
	out.SessionClosed = request.SessionClosed
	out.Records = make([]json.RawMessage, 0, len(request.Records))
	out.Redactions = make([]map[string]int, 0, len(request.Records))
	for _, record := range request.Records {
		redacted := transcripts.RedactTranscript(record)
		if redacted.RuntimeTokenLeak || !json.Valid(redacted.Content) {
			return nil, "", errors.New("SDK transcript redaction failed closed")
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
		return errors.New("invalid epoch-fenced SDK transcript capture")
	}
	var request pushRequest
	if err := json.Unmarshal(capture.Payload, &request); err != nil || (len(request.Records) == 0 && !request.SessionClosed) || len(request.Redactions) != len(request.Records) {
		return errors.New("invalid redacted SDK transcript capture payload")
	}
	for _, counts := range request.Redactions {
		for reason, count := range counts {
			if reason == "" || count < 0 {
				return errors.New("invalid SDK transcript redaction metadata")
			}
		}
	}
	return s.appendRedactedRecords(ctx, request.RunID, request.Records, request.Redactions, capture.Epoch, request.SessionClosed)
}

func NewPushSource(backlog *DurableBacklog) (*PushSource, error) {
	if backlog == nil {
		return nil, errors.New("transcript push source requires durable backlog")
	}
	if err := os.MkdirAll(filepath.Join(backlog.dir, "sdk"), 0700); err != nil {
		return nil, err
	}
	return &PushSource{backlog: backlog}, nil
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
	var lastSeq uint64
	for _, record := range records {
		var envelope struct {
			Trace struct {
				AgentRunID string `json:"agent_run_id"`
			} `json:"trace"`
			RecordSeq uint64 `json:"record_seq"`
		}
		if len(record) == 0 || len(record) > keiruntime.MaxTranscriptSocketRequestBytes || !json.Valid(record) || json.Unmarshal(record, &envelope) != nil || envelope.Trace.AgentRunID != runID || envelope.RecordSeq == 0 || envelope.RecordSeq <= lastSeq {
			return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "records must be valid, ordered, and belong to agent_run_id")
		}
		lastSeq = envelope.RecordSeq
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
	if cursor.Epoch != 0 && cursor.Epoch != epoch {
		return pushPermanent(http.StatusConflict, "transcript_capture_epoch_stale", "transcript capture epoch is stale")
	}
	if cursor.Closed && len(records) > 0 {
		for _, raw := range records {
			var record struct {
				RecordSeq uint64 `json:"record_seq"`
			}
			if json.Unmarshal(raw, &record) != nil || record.RecordSeq > cursor.LastAcceptedRecordSeq {
				return pushPermanent(http.StatusConflict, "transcript_session_closed", "transcript session is already closed")
			}
		}
	}
	cursor.Epoch = epoch
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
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
	var encoded strings.Builder
	accepted := cursor.LastAcceptedRecordSeq
	for i, record := range records {
		var envelope struct {
			Trace struct {
				AgentRunID string `json:"agent_run_id"`
			} `json:"trace"`
			RecordSeq uint64 `json:"record_seq"`
		}
		if len(record) == 0 || len(record) > keiruntime.MaxTranscriptSocketRequestBytes || !json.Valid(record) || json.Unmarshal(record, &envelope) != nil || envelope.Trace.AgentRunID != runID || envelope.RecordSeq == 0 {
			return pushPermanent(http.StatusBadRequest, "invalid_transcript_record", "redacted transcript record is invalid or mismatched")
		}
		if envelope.RecordSeq <= accepted {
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
		accepted = envelope.RecordSeq
	}
	b := s.backlog
	b.mu.Lock()
	defer b.mu.Unlock()
	if encoded.Len() > 0 {
		_, total, err := b.entriesLocked()
		if err != nil {
			return pushRetryable(err)
		}
		spoolBytes, err := b.sdkSpoolBytesLocked()
		if err != nil {
			return pushRetryable(err)
		}
		if total+spoolBytes+int64(encoded.Len()) > b.capBytes {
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
		cursor.LastAcceptedRecordSeq = accepted
		cursor.LastRecordAt = time.Now().UTC()
	}
	if closed {
		cursor.Closed = true
	}
	if err := s.savePushCursor(runID, cursor); err != nil {
		return pushRetryable(err)
	}
	if err := ctx.Err(); err != nil {
		return pushRetryable(fmt.Errorf("transcript source durably appended: %w", err))
	}
	return nil
}

func (s *PushSource) closeSourceLocked(runID string, epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor, err := s.loadPushCursor(runID)
	if err != nil {
		return pushRetryable(err)
	}
	if cursor.Epoch != 0 && cursor.Epoch != epoch {
		return pushPermanent(http.StatusConflict, "transcript_capture_epoch_stale", "transcript capture epoch is stale")
	}
	cursor.Epoch, cursor.Closed = epoch, true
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

// ProcessPushSource scans the durable SDK file source through the ordinary
// redactor/chunker, sealer and sealed-only backlog handoff.
func (s *PushSource) processPushSourceWholeFile(ctx context.Context, runID string, pipeline PushPipeline) error {
	if pipeline.Settings == nil || pipeline.Canonical == nil || pipeline.Sealer.Signer == nil || pipeline.Sealer.SignerKeyID == "" || pipeline.Sealer.DigestKeyID == "" || len(pipeline.Sealer.DigestKey) == 0 || len(pipeline.Recipients) == 0 {
		return errors.New("transcript source, settings, canonical identity, signing key, digest key and recipients are required")
	}
	settings := pipeline.Settings()
	if !settings.Known || !settings.Enabled || settings.Epoch == 0 {
		return errors.New("transcript capture settings unavailable or disabled")
	}
	entries, err := s.ReadPushSourceEntries(runID)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	records := make([]Record, len(entries))
	for _, entry := range entries {
		if entry.Epoch != settings.Epoch {
			return errors.New("SDK transcript source capture epoch is stale")
		}
	}
	redactionsBySeq := make(map[uint64]map[string]int, len(entries))
	canonicalRunID, canonicalSessionID := "", ""
	resolver, hasResolver := pipeline.Canonical.(CanonicalTraceResolver)
	for i, entry := range entries {
		if err := json.Unmarshal(entry.Record, &records[i]); err != nil {
			return fmt.Errorf("decode SDK transcript source record: %w", err)
		}
		for reason, count := range entry.Redactions {
			if reason == "" || count < 0 {
				return errors.New("SDK transcript source redaction metadata is invalid")
			}
		}
		counts := make(map[string]int, len(entry.Redactions))
		for reason, count := range entry.Redactions {
			counts[reason] = count
		}
		redactionsBySeq[records[i].RecordSeq] = counts
		trace, err := recordTrace(records[i])
		if err != nil || trace.AgentRunID != runID {
			return errors.New("SDK transcript source run identity mismatch")
		}
		if hasResolver {
			var canonicalTrace traceref.TraceRef
			if err := json.Unmarshal(records[i].Trace, &canonicalTrace); err != nil {
				return errors.New("invalid SDK transcript TraceRef")
			}
			canonicalTrace, ready, err := resolver.ResolveCanonicalTrace(ctx, canonicalTrace)
			if err != nil {
				return fmt.Errorf("canonical-session gate unavailable: %w", err)
			}
			if !ready {
				return errors.New("SDK transcript session or run is not canonical yet")
			}
			encodedTrace, err := json.Marshal(canonicalTrace)
			if err != nil {
				return fmt.Errorf("encode canonical SDK transcript trace: %w", err)
			}
			records[i].Trace = encodedTrace
		} else {
			canonical, err := pipeline.Canonical.IsCanonicalSession(ctx, trace.TraceSessionID)
			if err != nil {
				return fmt.Errorf("canonical-session gate unavailable: %w", err)
			}
			if !canonical {
				return errors.New("SDK transcript session is not canonical")
			}
		}
		resolved, err := recordTrace(records[i])
		if err != nil {
			return err
		}
		if canonicalRunID != "" && (canonicalRunID != resolved.AgentRunID || canonicalSessionID != resolved.TraceSessionID) {
			return errors.New("SDK transcript source resolves to multiple canonical runs")
		}
		canonicalRunID, canonicalSessionID = resolved.AgentRunID, resolved.TraceSessionID
		records[i].SourceID = "sdk:" + canonicalRunID
	}
	trace, err := recordTrace(records[0])
	if err != nil {
		return err
	}
	chunks, err := ChunkRecords(records, pipeline.Sealer.DigestKey, pipeline.Sealer.DigestKeyID)
	if err != nil {
		return fmt.Errorf("redact and chunk SDK transcript source: %w", err)
	}
	binding := pipeline.Binding
	binding.SourceID, binding.TraceSessionID, binding.AgentRunID = "sdk:"+canonicalRunID, trace.TraceSessionID, canonicalRunID
	sealed, err := pipeline.Sealer.Seal(chunks, binding, pipeline.Recipients)
	if err != nil {
		return fmt.Errorf("seal SDK transcript source: %w", err)
	}
	for i, chunk := range chunks {
		ref := traceref.TraceRef{}
		if err := json.Unmarshal(chunk.Records[0].Trace, &ref); err != nil {
			return fmt.Errorf("decode SDK transcript trace: %w", err)
		}
		ids := make([]string, 0, len(sealed[i].Envelope.Header.Wraps))
		for _, wrap := range sealed[i].Envelope.Header.Wraps {
			ids = append(ids, wrap.KeyID)
		}
		chunkRedactions := make(map[string]int)
		for _, record := range chunk.Records {
			for reason, count := range redactionsBySeq[record.RecordSeq] {
				chunkRedactions[reason] += count
			}
		}
		metadata := UploadMetadata{
			Trace: ref, SourceID: chunk.SourceID, ChunkSeq: binding.ChunkSeq + uint64(i), Tail: chunk.Tail,
			FirstRecordSeq: chunk.FirstRecordSeq, LastRecordSeq: chunk.LastRecordSeq,
			RecordCount: sealed[i].RecordCount, PlainBytes: sealed[i].PlainBytes,
			ContentDigest: sealed[i].Envelope.Header.Binding.ContentDigest, RecipientKeyIDs: ids, Redactions: chunkRedactions,
			HarnessKind: chunk.Records[0].HarnessKind, PipelineVersion: sealed[i].PipelineVersion,
		}
		if err := s.backlog.AddSealedChunk(sealed[i], metadata); err != nil {
			return fmt.Errorf("persist sealed SDK transcript chunk: %w", err)
		}
	}
	return nil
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
	var runs []string
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		name := strings.TrimSuffix(file.Name(), ".jsonl")
		id, err := uuid.Parse(name)
		if err != nil || id.String() != name {
			return nil, errors.New("invalid SDK transcript spool filename")
		}
		runs = append(runs, name)
	}
	sort.Strings(runs)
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
