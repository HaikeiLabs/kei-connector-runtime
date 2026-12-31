package transcript

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
)

const (
	pushSourceTailIdleInterval = time.Minute
	pushSourceIdleRetireAfter  = 30 * time.Minute
	pushSourceTailInterval     = 10 * time.Minute
	pushCanonicalWaitTimeout   = 24 * time.Hour
)

var errPushCanonicalPending = errors.New("SDK transcript session is not canonical yet")

type pushChunkRead struct {
	Chunk      Chunk
	Redactions map[uint64]map[string]int
	EndOffset  int64
	HasChunk   bool
	More       bool
}

// ProcessPushSource resumes from a durable per-source cursor. It holds only
// one chunk (4 MiB or 2,000 records) plus the single candidate record that
// determines whether the chunk boundary is sealed or remains a tail.
func (s *PushSource) ProcessPushSource(ctx context.Context, runID string, pipeline PushPipeline) error {
	if pipeline.Settings == nil || pipeline.Canonical == nil || pipeline.Sealer.Signer == nil || pipeline.Sealer.SignerKeyID == "" || pipeline.Sealer.DigestKeyID == "" || len(pipeline.Sealer.DigestKey) == 0 || len(pipeline.Recipients) == 0 {
		return errors.New("transcript source, settings, canonical identity, signing key, digest key and recipients are required")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		settings := pipeline.Settings()
		if !settings.Known || !settings.Enabled || settings.Epoch == 0 {
			return errors.New("transcript capture settings unavailable or disabled")
		}
		var cursor pushSourceCursor
		if err := s.coordinatorCommit(settings.Epoch, func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			var err error
			cursor, err = s.loadPushCursor(runID)
			if err == nil && cursor.Epoch == 0 {
				cursor.Epoch = settings.Epoch
				err = s.savePushCursor(runID, cursor)
			}
			if err == nil && cursor.LastRecordAt.IsZero() {
				path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
				if info, statErr := os.Stat(path); statErr == nil && !info.IsDir() {
					cursor.LastRecordAt = info.ModTime().UTC()
					err = s.savePushCursor(runID, cursor)
				} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
					err = statErr
				}
			}
			return err
		}); err != nil {
			return err
		}
		if cursor.Epoch != settings.Epoch {
			return errors.New("SDK transcript source capture epoch is stale")
		}
		now := time.Now()
		if pipeline.Now != nil {
			now = pipeline.Now()
		}
		if cursor.Closed && cursor.LastSealedRecordSeq >= cursor.LastAcceptedRecordSeq {
			return s.coordinatorCommit(settings.Epoch, func() error {
				s.mu.Lock()
				defer s.mu.Unlock()
				latest, err := s.loadPushCursor(runID)
				if err != nil {
					return err
				}
				if latest.Epoch != settings.Epoch || !latest.Closed || latest.LastSealedRecordSeq < latest.LastAcceptedRecordSeq {
					return errors.New("SDK transcript cursor changed before closed-source cleanup")
				}
				return s.deleteClosedSource(runID)
			})
		}

		read, err := s.readPushChunk(ctx, runID, cursor, settings.Epoch, pipeline.Canonical, pipeline.Sealer.DigestKey, pipeline.Sealer.DigestKeyID)
		if errors.Is(err, errPushCanonicalPending) {
			return s.handleCanonicalPending(runID, settings.Epoch, now)
		}
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if !cursor.CanonicalWaitStartedAt.IsZero() {
			if err := s.coordinatorCommit(settings.Epoch, func() error {
				s.mu.Lock()
				defer s.mu.Unlock()
				latest, err := s.loadPushCursor(runID)
				if err != nil {
					return err
				}
				if latest.Epoch != settings.Epoch || latest.Offset != cursor.Offset {
					return errors.New("SDK transcript cursor changed while clearing canonical wait")
				}
				latest.CanonicalWaitStartedAt = time.Time{}
				latest.CanonicalWaitAttempts = 0
				if err := s.savePushCursor(runID, latest); err != nil {
					return err
				}
				cursor.CanonicalWaitStartedAt = time.Time{}
				cursor.CanonicalWaitAttempts = 0
				return nil
			}); err != nil {
				return err
			}
		}
		if !read.HasChunk {
			if read.EndOffset > cursor.Offset {
				if err := s.coordinatorCommit(settings.Epoch, func() error {
					s.mu.Lock()
					defer s.mu.Unlock()
					if err := s.commitCursorIfCurrent(runID, cursor, func(latest *pushSourceCursor) error { latest.Offset = read.EndOffset; return nil }); err != nil {
						return err
					}
					latest, err := s.loadPushCursor(runID)
					if err != nil {
						return err
					}
					return s.compactSourceLocked(runID, &latest)
				}); err != nil {
					return err
				}
				continue
			}
			if cursor.Closed && cursor.LastSealedRecordSeq >= cursor.LastAcceptedRecordSeq {
				return s.coordinatorCommit(settings.Epoch, func() error {
					s.mu.Lock()
					defer s.mu.Unlock()
					latest, err := s.loadPushCursor(runID)
					if err != nil {
						return err
					}
					if latest.Epoch != settings.Epoch || !latest.Closed || latest.Offset != cursor.Offset || latest.LastSealedRecordSeq < latest.LastAcceptedRecordSeq {
						return errors.New("closed SDK transcript source changed before cleanup")
					}
					return s.deleteClosedSource(runID)
				})
			}
			return nil
		}
		chunk := read.Chunk
		idleRetirement := false
		if chunk.Tail {
			idleFor := now.Sub(cursor.LastRecordAt)
			idleRetirement = !cursor.Closed && (cursor.IdleRetiring || idleFor >= pushSourceIdleRetireAfter)
			if read.More || (!cursor.Closed && !idleRetirement && idleFor < pushSourceTailIdleInterval) || (!cursor.Closed && !idleRetirement && !cursor.LastTailUploadAt.IsZero() && now.Sub(cursor.LastTailUploadAt) < pushSourceTailInterval) {
				return nil
			}
			if !cursor.Closed && !idleRetirement && cursor.LastTailRecordSeq >= chunk.LastRecordSeq {
				return nil
			}
			if idleRetirement && !cursor.IdleRetiring {
				if err := s.coordinatorCommit(settings.Epoch, func() error {
					s.mu.Lock()
					defer s.mu.Unlock()
					latest, err := s.loadPushCursor(runID)
					if err != nil {
						return err
					}
					info, err := os.Stat(filepath.Join(s.backlog.dir, "sdk", runID+".jsonl"))
					if err != nil {
						return err
					}
					if latest.Epoch != settings.Epoch || latest.Offset != cursor.Offset || latest.LastAcceptedRecordSeq != cursor.LastAcceptedRecordSeq || info.Size() != read.EndOffset {
						return errors.New("SDK source changed before idle retirement could be fenced")
					}
					latest.IdleRetiring = true
					if err := s.savePushCursor(runID, latest); err != nil {
						return err
					}
					cursor.IdleRetiring = true
					return nil
				}); err != nil {
					return err
				}
			}
		}
		finalizeTail := chunk.Tail && (cursor.Closed || idleRetirement)
		if finalizeTail {
			chunk.Tail = false
		}
		chunkSeq := cursor.NextChunkSeq
		if finalizeTail && cursor.LastTailRecordSeq >= chunk.LastRecordSeq {
			chunkSeq++
		}
		binding := pipeline.Binding
		binding.SourceID, binding.TraceSessionID, binding.AgentRunID = chunk.SourceID, chunk.TraceSessionID, chunk.AgentRunID
		binding.ChunkSeq = chunkSeq
		sealed, err := pipeline.Sealer.Seal([]Chunk{chunk}, binding, pipeline.Recipients)
		if err != nil {
			return fmt.Errorf("seal SDK transcript source: %w", err)
		}
		if len(sealed) != 1 {
			return errors.New("SDK transcript source did not produce exactly one sealed chunk")
		}
		ref := traceref.TraceRef{}
		if err := json.Unmarshal(chunk.Records[0].Trace, &ref); err != nil {
			return fmt.Errorf("decode SDK transcript trace: %w", err)
		}
		keyIDs := make([]string, 0, len(sealed[0].Envelope.Header.Wraps))
		for _, wrap := range sealed[0].Envelope.Header.Wraps {
			keyIDs = append(keyIDs, wrap.KeyID)
		}
		chunkRedactions := make(map[string]int)
		var firstObservedAt, lastObservedAt *time.Time
		for _, record := range chunk.Records {
			for reason, count := range read.Redactions[record.RecordSeq] {
				chunkRedactions[reason] += count
			}
			if record.ObservedAt != nil {
				observedAt, err := time.Parse(time.RFC3339Nano, *record.ObservedAt)
				if err != nil {
					return fmt.Errorf("parse SDK transcript observed_at: %w", err)
				}
				observedAt = observedAt.UTC()
				if firstObservedAt == nil || observedAt.Before(*firstObservedAt) {
					firstObservedAt = &observedAt
				}
				if lastObservedAt == nil || observedAt.After(*lastObservedAt) {
					lastObservedAt = &observedAt
				}
			}
		}
		metadata := UploadMetadata{
			Trace: ref, SourceID: chunk.SourceID, ChunkSeq: chunkSeq, Tail: chunk.Tail,
			FirstRecordSeq: chunk.FirstRecordSeq, LastRecordSeq: chunk.LastRecordSeq,
			FirstObservedAt: firstObservedAt, LastObservedAt: lastObservedAt,
			RecordCount: sealed[0].RecordCount, PlainBytes: sealed[0].PlainBytes,
			ContentDigest: sealed[0].Envelope.Header.Binding.ContentDigest, RecipientKeyIDs: keyIDs,
			Redactions: chunkRedactions, HarnessKind: chunk.Records[0].HarnessKind,
			PipelineVersion: sealed[0].PipelineVersion, CaptureEpoch: settings.Epoch,
		}
		releaseBytes := int64(0)
		if !chunk.Tail {
			releaseBytes = read.EndOffset
		}
		if err := s.coordinatorCommit(settings.Epoch, func() error {
			s.mu.Lock()
			defer s.mu.Unlock()
			latest, err := s.loadPushCursor(runID)
			if err != nil {
				return err
			}
			if latest.Epoch != settings.Epoch || latest.Offset != cursor.Offset || latest.NextChunkSeq != cursor.NextChunkSeq {
				return errors.New("SDK transcript cursor changed during chunk sealing")
			}
			if chunk.Tail && latest.LastAcceptedRecordSeq > chunk.LastRecordSeq {
				return errors.New("SDK transcript source grew while sealing tail")
			}
			commitSource := func() error {
				if chunk.LastRecordSeq > latest.LastAcceptedRecordSeq {
					latest.LastAcceptedRecordSeq = chunk.LastRecordSeq
				}
				if chunk.Tail {
					latest.LastTailRecordSeq, latest.LastTailUploadAt = chunk.LastRecordSeq, time.Now().UTC()
				} else {
					latest.Offset, latest.LastSealedRecordSeq = read.EndOffset, chunk.LastRecordSeq
					latest.NextChunkSeq = chunkSeq + 1
					if idleRetirement {
						latest.Closed, latest.IdleClosed = true, true
						latest.LastTailRecordSeq, latest.LastTailUploadAt = 0, time.Time{}
					}
				}
				if err := s.savePushCursor(runID, latest); err != nil {
					return err
				}
				if latest.Closed && latest.LastAcceptedRecordSeq <= chunk.LastRecordSeq {
					return s.deleteClosedSource(runID)
				}
				if !chunk.Tail {
					return s.compactSourceBacklogLocked(runID, &latest)
				}
				return nil
			}
			return s.backlog.AddSealedChunkWithSourceCommit(sealed[0], metadata, releaseBytes, commitSource)
		}); err != nil {
			return fmt.Errorf("persist SDK transcript chunk: %w", err)
		}
		if chunk.Tail {
			return nil
		}
	}
}

func (s *PushSource) handleCanonicalPending(runID string, epoch uint64, now time.Time) error {
	return s.coordinatorCommit(epoch, func() error {
		s.mu.Lock()
		defer s.mu.Unlock()
		cursor, err := s.loadPushCursor(runID)
		if err != nil {
			return err
		}
		if cursor.Epoch != epoch {
			return errors.New("SDK transcript source epoch changed while waiting for canonical session")
		}
		if cursor.CanonicalWaitStartedAt.IsZero() {
			cursor.CanonicalWaitStartedAt = now.UTC()
		}
		cursor.CanonicalWaitAttempts++
		if now.Sub(cursor.CanonicalWaitStartedAt) < pushCanonicalWaitTimeout {
			return s.savePushCursor(runID, cursor)
		}
		path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
		count, err := countPushSourceRecordsFrom(path, cursor.Offset)
		if err != nil {
			return err
		}
		file, err := os.OpenFile(path, os.O_RDWR, 0600)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		info, err := file.Stat()
		if err == nil && cursor.Offset > info.Size() {
			err = errors.New("SDK canonical-wait cursor exceeds source size")
		}
		if err == nil {
			err = file.Truncate(cursor.Offset)
		}
		if err == nil {
			err = file.Sync()
		}
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			return errors.Join(err, closeErr)
		}
		cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
		cursor.ReplayDigests = nil
		cursor.CanonicalWaitStartedAt = time.Time{}
		cursor.CanonicalWaitAttempts = 0
		cursor.IdleRetiring = false
		if err := s.savePushCursor(runID, cursor); err != nil {
			return err
		}
		if cursor.Offset == 0 {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := s.syncSDKDir(); err != nil {
			return err
		}
		s.backlog.mu.Lock()
		s.backlog.recordDropLocked("canonical_session_timeout", count)
		s.backlog.mu.Unlock()
		return nil
	})
}

func countPushSourceRecordsFrom(path string, offset int64) (int64, error) {
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return 0, err
	}
	if offset < 0 || offset > info.Size() {
		return 0, errors.New("SDK canonical-wait cursor exceeds source size")
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	reader := bufio.NewReaderSize(file, 64<<10)
	var count int64
	for {
		line, _, readErr := readPushLine(reader, keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
		if len(line) > 0 {
			count++
		}
		if readErr == io.EOF {
			return count, nil
		}
		if readErr != nil {
			return count, readErr
		}
	}
}

func (s *PushSource) coordinatorCommit(epoch uint64, commit func() error) error {
	if s.coordinator == nil {
		return errors.New("transcript capture coordinator unavailable")
	}
	return s.coordinator.CommitCapture(epoch, commit)
}

// readPushChunk builds one deterministic chunk directly from the source file.
// It consumes a record only after adding it to the current chunk; a candidate
// that crosses a boundary is left for the next cursor pass.
func (s *PushSource) readPushChunk(ctx context.Context, runID string, cursor pushSourceCursor, epoch uint64, canonical CanonicalSession, digestKey []byte, digestKeyID string) (pushChunkRead, error) {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	file, err := os.Open(path)
	if err != nil {
		return pushChunkRead{}, err
	}
	defer file.Close()
	if _, err := file.Seek(cursor.Offset, io.SeekStart); err != nil {
		return pushChunkRead{}, err
	}
	reader := bufio.NewReaderSize(file, 64<<10)
	out := pushChunkRead{EndOffset: cursor.Offset, Redactions: make(map[uint64]map[string]int)}
	pending := make([]Record, 0, MaxChunkRecords)
	pendingBytes := 0
	var pendingTrace traceref.TraceRef
	for len(pending) < MaxChunkRecords {
		if err := ctx.Err(); err != nil {
			return pushChunkRead{}, err
		}
		line, lineBytes, readErr := readPushLine(reader, (1<<20)+(64<<10))
		if len(line) == 0 && readErr == io.EOF {
			break
		}
		if readErr == io.EOF && (len(line) == 0 || line[len(line)-1] != '\n') {
			out.More = true
			break
		}
		if readErr != nil && readErr != io.EOF {
			return pushChunkRead{}, readErr
		}
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		var entry pushSourceEntry
		if !json.Valid(line) || json.Unmarshal(line, &entry) != nil || entry.Epoch == 0 || !json.Valid(entry.Record) {
			s.backlog.RecordDrop("malformed_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		if entry.Epoch != epoch {
			return pushChunkRead{}, errors.New("SDK transcript source capture epoch is stale")
		}
		var record Record
		if err := json.Unmarshal(entry.Record, &record); err != nil {
			s.backlog.RecordDrop("malformed_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		trace, err := recordTrace(record)
		if err != nil || trace.AgentRunID != runID {
			s.backlog.RecordDrop("malformed_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		var traceRef traceref.TraceRef
		if err := json.Unmarshal(record.Trace, &traceRef); err != nil || record.RecordSeq == 0 || !json.Valid(record.Native) {
			s.backlog.RecordDrop("malformed_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		resolved := traceRef
		if resolver, ok := canonical.(CanonicalTraceResolver); ok {
			var ready bool
			resolved, ready, err = resolver.ResolveCanonicalTrace(ctx, traceRef)
			if err != nil {
				return pushChunkRead{}, fmt.Errorf("canonical-session gate unavailable: %w", err)
			}
			if !ready {
				if len(pending) > 0 {
					out.Chunk, err = buildPushChunk(pending, false, digestKey, digestKeyID)
					if err != nil {
						return pushChunkRead{}, err
					}
					out.HasChunk, out.More = true, true
					return out, nil
				}
				return pushChunkRead{}, errPushCanonicalPending
			}
		} else {
			ready, gateErr := canonical.IsCanonicalSession(ctx, traceRef.TraceSessionID.String())
			if gateErr != nil {
				return pushChunkRead{}, fmt.Errorf("canonical-session gate unavailable: %w", gateErr)
			}
			if !ready {
				if len(pending) > 0 {
					out.Chunk, err = buildPushChunk(pending, false, digestKey, digestKeyID)
					if err != nil {
						return pushChunkRead{}, err
					}
					out.HasChunk, out.More = true, true
					return out, nil
				}
				return pushChunkRead{}, errPushCanonicalPending
			}
		}
		record.Trace, err = json.Marshal(resolved)
		if err != nil {
			return pushChunkRead{}, err
		}
		record.SourceID = "sdk:" + resolved.AgentRunID.String()
		if recordInputBound(record) > MaxRecordInputBytes {
			s.backlog.RecordDrop("malformed_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		record, err = redactRecord(record)
		if err != nil {
			s.backlog.RecordDrop("invalid_source_record")
			out.EndOffset += int64(lineBytes)
			continue
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			return pushChunkRead{}, err
		}
		size := len(encoded) + 1
		if len(pending) > 0 && (resolved.AgentRunID != pendingTrace.AgentRunID || resolved.TraceSessionID != pendingTrace.TraceSessionID || record.SourceID != pending[0].SourceID) {
			out.Chunk, err = buildPushChunk(pending, false, digestKey, digestKeyID)
			if err != nil {
				return pushChunkRead{}, err
			}
			out.HasChunk, out.More = true, true
			return out, nil
		}
		if len(pending) > 0 && (len(pending) >= MaxChunkRecords || pendingBytes+size > MaxChunkBytes) {
			out.Chunk, err = buildPushChunk(pending, false, digestKey, digestKeyID)
			if err != nil {
				return pushChunkRead{}, err
			}
			out.HasChunk, out.More = true, true
			return out, nil
		}
		if len(pending) == 0 {
			pendingTrace = resolved
		}
		pending = append(pending, record)
		pendingBytes += size
		out.Redactions[record.RecordSeq] = entry.Redactions
		out.EndOffset += int64(lineBytes)
		if len(pending) == MaxChunkRecords {
			out.Chunk, err = buildPushChunk(pending, false, digestKey, digestKeyID)
			if err != nil {
				return pushChunkRead{}, err
			}
			out.HasChunk, out.More = true, true
			return out, nil
		}
	}
	if len(pending) == 0 {
		return out, nil
	}
	if out.More { // a torn final line cannot finalize a tail
		out.EndOffset = cursor.Offset
		return out, nil
	}
	chunk, err := buildPushChunk(pending, true, digestKey, digestKeyID)
	if err != nil {
		return pushChunkRead{}, err
	}
	out.Chunk, out.HasChunk = chunk, true
	return out, nil
}

func buildPushChunk(records []Record, tail bool, digestKey []byte, digestKeyID string) (Chunk, error) {
	chunks, err := ChunkRecords(records, digestKey, digestKeyID)
	if err != nil {
		return Chunk{}, err
	}
	if len(chunks) != 1 {
		return Chunk{}, errors.New("SDK transcript chunk builder returned multiple chunks")
	}
	chunks[0].Tail = tail
	return chunks[0], nil
}
