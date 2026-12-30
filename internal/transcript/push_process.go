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
)

const (
	pushSourceIdleInterval = time.Minute
	pushSourceTailInterval = 10 * time.Minute
	// Agentware may crash without its close request. After two tail intervals,
	// retire the source; a later post can reopen it without reusing old bytes.
	pushSourceRetireIdleInterval = 30 * time.Minute
)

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
		if !cursor.Closed && !cursor.LastRecordAt.IsZero() && now.Sub(cursor.LastRecordAt) >= pushSourceRetireIdleInterval {
			if err := s.coordinatorCommit(settings.Epoch, func() error {
				s.mu.Lock()
				defer s.mu.Unlock()
				latest, err := s.loadPushCursor(runID)
				if err != nil {
					return err
				}
				if latest.Epoch != settings.Epoch || latest.Closed || !latest.LastRecordAt.Equal(cursor.LastRecordAt) {
					return errors.New("SDK transcript source changed before idle retirement")
				}
				latest.Closed, latest.IdleClosed = true, true
				return s.savePushCursor(runID, latest)
			}); err != nil {
				return err
			}
			cursor.Closed, cursor.IdleClosed = true, true
		}
		if cursor.LastTailRecordSeq != 0 && cursor.LastTailRecordSeq >= cursor.LastAcceptedRecordSeq {
			if !cursor.Closed {
				return nil
			}
			return s.coordinatorCommit(settings.Epoch, func() error {
				s.mu.Lock()
				defer s.mu.Unlock()
				latest, err := s.loadPushCursor(runID)
				if err != nil {
					return err
				}
				if latest.Epoch != settings.Epoch || latest.LastTailRecordSeq < latest.LastAcceptedRecordSeq {
					return errors.New("SDK transcript cursor changed before closed-source cleanup")
				}
				return s.deleteClosedSource(runID)
			})
		}
		read, err := s.readPushChunk(ctx, runID, cursor, settings.Epoch, pipeline.Canonical, pipeline.Sealer.DigestKey, pipeline.Sealer.DigestKeyID)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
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
		if chunk.Tail {
			if read.More || now.Sub(cursor.LastRecordAt) < pushSourceIdleInterval || (!cursor.LastTailUploadAt.IsZero() && now.Sub(cursor.LastTailUploadAt) < pushSourceTailInterval) {
				return nil
			}
			if cursor.LastTailRecordSeq >= chunk.LastRecordSeq {
				return nil
			}
		}
		binding := pipeline.Binding
		binding.SourceID, binding.TraceSessionID, binding.AgentRunID = chunk.SourceID, chunk.TraceSessionID, chunk.AgentRunID
		binding.ChunkSeq = cursor.NextChunkSeq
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
		for _, record := range chunk.Records {
			for reason, count := range read.Redactions[record.RecordSeq] {
				chunkRedactions[reason] += count
			}
		}
		metadata := UploadMetadata{
			Trace: ref, SourceID: chunk.SourceID, ChunkSeq: cursor.NextChunkSeq, Tail: chunk.Tail,
			FirstRecordSeq: chunk.FirstRecordSeq, LastRecordSeq: chunk.LastRecordSeq,
			RecordCount: sealed[0].RecordCount, PlainBytes: sealed[0].PlainBytes,
			ContentDigest: sealed[0].Envelope.Header.Binding.ContentDigest, RecipientKeyIDs: keyIDs,
			Redactions: chunkRedactions, HarnessKind: chunk.Records[0].HarnessKind,
			PipelineVersion: sealed[0].PipelineVersion, CaptureEpoch: settings.Epoch,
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
			if err := s.backlog.AddSealedChunk(sealed[0], metadata); err != nil {
				return err
			}
			if chunk.LastRecordSeq > latest.LastAcceptedRecordSeq {
				latest.LastAcceptedRecordSeq = chunk.LastRecordSeq
			}
			if chunk.Tail {
				latest.LastTailRecordSeq, latest.LastTailUploadAt = chunk.LastRecordSeq, time.Now().UTC()
			} else {
				latest.Offset, latest.LastSealedRecordSeq = read.EndOffset, chunk.LastRecordSeq
				latest.NextChunkSeq++
			}
			if err := s.savePushCursor(runID, latest); err != nil {
				return err
			}
			if latest.Closed && latest.LastAcceptedRecordSeq <= chunk.LastRecordSeq {
				return s.deleteClosedSource(runID)
			}
			if !chunk.Tail {
				return s.compactSourceLocked(runID, &latest)
			}
			return nil
		}); err != nil {
			return fmt.Errorf("persist SDK transcript chunk: %w", err)
		}
		if chunk.Tail {
			return nil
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
				return pushChunkRead{}, errors.New("SDK transcript session is not canonical yet")
			}
		} else {
			ready, gateErr := canonical.IsCanonicalSession(ctx, traceRef.TraceSessionID.String())
			if gateErr != nil {
				return pushChunkRead{}, fmt.Errorf("canonical-session gate unavailable: %w", gateErr)
			}
			if !ready {
				return pushChunkRead{}, errors.New("SDK transcript session is not canonical yet")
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
