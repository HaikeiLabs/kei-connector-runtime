package transcript

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

// PushSource stores SDK records as a replayable JSONL file source. Files are
// deliberately retained until the ordinary source cursor/sealer owns cleanup.
type PushSource struct {
	backlog *DurableBacklog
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
	if err := ctx.Err(); err != nil {
		return err
	}
	parsedRunID, err := uuid.Parse(runID)
	if err != nil || parsedRunID.String() != runID || len(records) == 0 {
		return errors.New("canonical run ID and records are required")
	}
	var encoded strings.Builder
	for _, record := range records {
		var envelope struct {
			Trace struct {
				AgentRunID string `json:"agent_run_id"`
			} `json:"trace"`
		}
		if !json.Valid(record) || json.Unmarshal(record, &envelope) != nil {
			return errors.New("invalid transcript record")
		}
		if envelope.Trace.AgentRunID != runID {
			return errors.New("transcript record run ID mismatch")
		}
		encoded.Write(record)
		encoded.WriteByte('\n')
	}
	b := s.backlog
	b.mu.Lock()
	defer b.mu.Unlock()
	_, total, err := b.entriesLocked()
	if err != nil {
		return err
	}
	spoolBytes, err := b.sdkSpoolBytesLocked()
	if err != nil {
		return err
	}
	if total+spoolBytes+int64(encoded.Len()) > b.capBytes {
		return errors.New("transcript backlog cap exceeded")
	}
	path := filepath.Join(b.dir, "sdk", runID+".jsonl")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	writer := bufio.NewWriter(file)
	if _, err := writer.WriteString(encoded.String()); err != nil {
		file.Close()
		return err
	}
	if err := writer.Flush(); err != nil {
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
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("transcript spool append canceled after durable write: %w", err)
	}
	return nil
}

// ReadPushSource replays records from the durable file source without changing
// its bytes, so a restart with a lost cursor produces the same input chunks.
func (s *PushSource) ReadPushSource(runID string) ([]json.RawMessage, error) {
	path := filepath.Join(s.backlog.dir, "sdk", runID+".jsonl")
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var records []json.RawMessage
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64<<10), 2<<20)
	for scanner.Scan() {
		line := append(json.RawMessage(nil), scanner.Bytes()...)
		if !json.Valid(line) {
			return nil, errors.New("invalid record in transcript push source")
		}
		records = append(records, line)
	}
	return records, scanner.Err()
}
