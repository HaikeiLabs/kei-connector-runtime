package transcript

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/traceref"
	keiruntime "github.com/HaikeiLabs/kei-connector-runtime/runtime"
	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

const (
	DefaultTranscriptBudget     = 2 << 20 // bytes per minute
	DefaultTranscriptBurst      = 8 << 20
	DefaultTranscriptBacklog    = 50 << 20
	MemoryTranscriptBacklog     = 8 << 20
	maxTranscriptChunkOvershoot = MaxChunkBytes + MaxChunkBytes/2 + (256 << 10)
	sourceCommitStateReserve    = 256 << 10
	DefaultTranscriptFlush      = 5 * time.Second
	DefaultTranscriptScan       = 5 * time.Minute
	MaxTranscriptRequestBytes   = 16 << 20
	transcriptEndpoint          = "/api/v1/runtime/transcript-chunks:batchCreate"
)

// UploadMetadata is the C6 batchCreate metadata part. Trace contains the
// canonical TraceRef; the ciphertext is a separate MIME part.
type UploadMetadata struct {
	Trace           traceref.TraceRef `json:"trace"`
	SourceID        string            `json:"source_id"`
	ChunkSeq        uint64            `json:"chunk_seq"`
	Tail            bool              `json:"tail"`
	FirstRecordSeq  uint64            `json:"first_record_seq"`
	LastRecordSeq   uint64            `json:"last_record_seq"`
	FirstObservedAt *time.Time        `json:"first_observed_at"`
	LastObservedAt  *time.Time        `json:"last_observed_at"`
	RecordCount     int               `json:"record_count"`
	PlainBytes      int               `json:"plain_bytes"`
	ContentDigest   string            `json:"content_digest"`
	RecipientKeyIDs []string          `json:"recipient_key_ids"`
	Redactions      map[string]int    `json:"redactions"`
	HarnessKind     string            `json:"harness_kind"`
	PipelineVersion string            `json:"pipeline_version"`
	CaptureEpoch    uint64            `json:"capture_epoch"`
}

// UploadItem is ciphertext plus C6 metadata. Construct items with
// NewUploadItemFromSealedChunk so the uploader path begins at the C8b sealer.
// The type boundary cannot prove records were redacted before sealing; that is
// owned by ChunkRecords/Sealer. Validation below rejects plaintext and broken bindings.
type UploadItem struct {
	Metadata   UploadMetadata `json:"metadata"`
	Ciphertext []byte         `json:"ciphertext"`
}

// NewUploadItemFromSealedChunk is the only supported queue-ingress path. C8b
// owns redaction and sealing; this function verifies the sealed header and its
// metadata identity but deliberately never decodes ciphertext content.
func NewUploadItemFromSealedChunk(chunk SealedChunk, metadata UploadMetadata) (UploadItem, error) {
	if metadata.Redactions == nil {
		metadata.Redactions = make(map[string]int)
	}
	if metadata.PipelineVersion != chunk.PipelineVersion || metadata.RecordCount != chunk.RecordCount || metadata.PlainBytes != chunk.PlainBytes || metadata.FirstRecordSeq != chunk.FirstRecordSeq || metadata.LastRecordSeq != chunk.LastRecordSeq {
		return UploadItem{}, errors.New("transcript metadata does not match C8b sealed chunk")
	}
	ciphertext, err := chunk.Envelope.Marshal()
	if err != nil {
		return UploadItem{}, err
	}
	item := UploadItem{Metadata: metadata, Ciphertext: ciphertext}
	if err := ValidateSealedUpload(item); err != nil {
		return UploadItem{}, err
	}
	return item, nil
}

// BatchResult mirrors the per-item C6 response. Retry is meaningful only for
// rejected items and is deliberately closed to the two specified values.
type BatchResult struct {
	Index     int             `json:"index"`
	Status    string          `json:"status"`
	ObjectKey string          `json:"object_key,omitempty"`
	Reason    string          `json:"reason,omitempty"`
	Retry     string          `json:"retry,omitempty"`
	Details   json.RawMessage `json:"details,omitempty"`
}

type BatchResponse struct {
	Results []BatchResult `json:"results"`
}

type UploadTransport interface {
	BatchCreate(context.Context, []UploadItem) (BatchResponse, error)
}

// BacklogCapError signals that adding this sealed chunk would exceed the
// durable backlog limit or its single-item over-cap allowance.
type BacklogCapError struct {
	Reason string
}

func (e *BacklogCapError) Error() string {
	if e == nil || e.Reason == "" {
		return "sealed transcript chunk exceeds backlog cap"
	}
	return e.Reason
}

type HTTPUploadTransport struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

// BatchCreate sends the C6 multipart/mixed request with one metadata part and
// one binary sealed-object part per chunk. It never sends plaintext records.
func (t HTTPUploadTransport) BatchCreate(ctx context.Context, items []UploadItem) (BatchResponse, error) {
	var response BatchResponse
	if len(items) == 0 {
		return response, nil
	}
	base, err := url.Parse(t.BaseURL)
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || t.Token == "" {
		return response, errors.New("transcript upload endpoint and runtime token are required")
	}
	base.Path = strings.TrimRight(base.Path, "/") + transcriptEndpoint
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	var requestBytes int64
	for i, item := range items {
		if err := ValidateSealedUpload(item); err != nil {
			return response, fmt.Errorf("refuse invalid sealed transcript chunk: %w", err)
		}
		meta, err := json.Marshal(item.Metadata)
		if err != nil {
			return response, fmt.Errorf("encode transcript metadata: %w", err)
		}
		requestBytes += int64(len(meta) + len(item.Ciphertext) + 512)
		if requestBytes > MaxTranscriptRequestBytes {
			return response, errors.New("transcript batchCreate request exceeds 16 MiB")
		}
		if err := writeMIMEPart(writer, fmt.Sprintf("metadata-%d", i), "application/json", meta); err != nil {
			return response, err
		}
		if err := writeMIMEPart(writer, fmt.Sprintf("ciphertext-%d", i), "application/vnd.kei.seal", item.Ciphertext); err != nil {
			return response, err
		}
	}
	if err := writer.Close(); err != nil {
		return response, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base.String(), &body)
	if err != nil {
		return response, err
	}
	req.Header.Set("Authorization", "Bearer "+t.Token)
	req.Header.Set("Content-Type", "multipart/mixed; boundary="+writer.Boundary())
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return response, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return response, &UploadHTTPError{StatusCode: resp.StatusCode, RetryAfter: resp.Header.Get("Retry-After")}
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&response); err != nil {
		return response, fmt.Errorf("decode transcript batchCreate response: %w", err)
	}
	if len(response.Results) != len(items) {
		return BatchResponse{}, errors.New("transcript batchCreate response count mismatch")
	}
	return response, nil
}

type UploadHTTPError struct {
	StatusCode int
	RetryAfter string
}

func (e *UploadHTTPError) Error() string {
	return fmt.Sprintf("transcript batchCreate returned HTTP %d", e.StatusCode)
}

func writeMIMEPart(w *multipart.Writer, id, contentType string, data []byte) error {
	h := make(textproto.MIMEHeader)
	h.Set("Content-Type", contentType)
	h.Set("Content-ID", "<"+id+">")
	part, err := w.CreatePart(h)
	if err != nil {
		return err
	}
	_, err = part.Write(data)
	return err
}

// DurableBacklog is a file-backed FIFO. Files contain sealed envelopes and
// metadata only; each insertion/deletion is atomic with respect to the queue.
type DurableBacklog struct {
	mu             sync.Mutex
	dir            string
	capBytes       int64
	dropped        func(reason string, count int64)
	dropCounts     map[string]int64
	lastFenceState keiruntime.TranscriptCaptureState
	lastFenceEpoch uint64
	lastFenceKnown bool
}

func NewDurableBacklog(dir string, capBytes int64, memoryBacked bool, dropped func(string, int64)) (*DurableBacklog, error) {
	if dir == "" {
		return nil, errors.New("transcript backlog directory is required")
	}
	if capBytes <= 0 {
		capBytes = DefaultTranscriptBacklog
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return nil, err
	}
	detectedMemoryBacked := isMemoryBackedFilesystem(dir)
	if memoryBacked || detectedMemoryBacked {
		if capBytes > MemoryTranscriptBacklog {
			capBytes = MemoryTranscriptBacklog
		}
		if detectedMemoryBacked {
			logMemoryBacklogCap(dir)
		}
	}
	return &DurableBacklog{dir: dir, capBytes: capBytes, dropped: dropped, dropCounts: make(map[string]int64)}, nil
}

// AddSealedChunk persists only output from the C8b sealed-chunk boundary.
func (b *DurableBacklog) AddSealedChunk(chunk SealedChunk, metadata UploadMetadata) error {
	item, err := NewUploadItemFromSealedChunk(chunk, metadata)
	if err != nil {
		return fmt.Errorf("refuse invalid C8b sealed transcript chunk: %w", err)
	}
	return b.add(item)
}

// AddSealedChunkWithSourceCommit reserves the space released by a non-tail
// source prefix and holds the backlog lock until the caller commits that
// prefix. This prevents an uploader from observing the chunk before its source
// cursor has advanced, and prevents eviction of another run's sealed item. A
// finalized chunk may exceed the cap by one bounded item when its JSON upload
// encoding is larger than the source bytes it releases; no second overshoot is
// admitted before the uploader drains that item.
func (b *DurableBacklog) AddSealedChunkWithSourceCommit(chunk SealedChunk, metadata UploadMetadata, sourceReleaseBytes int64, commit func() error) error {
	if sourceReleaseBytes < 0 || commit == nil {
		return errors.New("source release bytes and commit callback are required")
	}
	item, err := NewUploadItemFromSealedChunk(chunk, metadata)
	if err != nil {
		return fmt.Errorf("refuse invalid C8b sealed transcript chunk: %w", err)
	}
	return b.addWithSourceCommit(item, sourceReleaseBytes, commit)
}

func (b *DurableBacklog) add(item UploadItem) error { return b.addInternal(item, 0, nil) }

func (b *DurableBacklog) addWithSourceCommit(item UploadItem, sourceReleaseBytes int64, commit func() error) error {
	return b.addInternal(item, sourceReleaseBytes, commit)
}

func (b *DurableBacklog) addInternal(item UploadItem, sourceReleaseBytes int64, sourceCommit func() error) error {
	if err := ValidateSealedUpload(item); err != nil {
		return fmt.Errorf("refuse invalid sealed transcript chunk: %w", err)
	}
	encoded, err := json.Marshal(item)
	if err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	entries, _, err := b.entriesLocked()
	if err != nil {
		return err
	}
	replaceName := ""
	for _, entry := range entries {
		data, err := os.ReadFile(filepath.Join(b.dir, entry.name))
		if err != nil {
			return err
		}
		var existing UploadItem
		if err := json.Unmarshal(data, &existing); err != nil {
			return fmt.Errorf("decode durable transcript backlog during deduplication: %w", err)
		}
		if !sameUploadIdentity(existing.Metadata, item.Metadata) {
			continue
		}
		if existing.Metadata.ContentDigest == item.Metadata.ContentDigest {
			if sourceCommit != nil {
				return sourceCommit()
			}
			return nil
		}
		if !item.Metadata.Tail || !existing.Metadata.Tail {
			return errors.New("conflicting sealed transcript chunk identity in backlog")
		}
		replaceName = entry.name
		break
	}
	if int64(len(encoded)) > b.capBytes && (sourceCommit == nil || int64(len(encoded)) > b.capBytes+maxTranscriptChunkOvershoot) {
		b.recordDropLocked("backlog_overflow", 1)
		return &BacklogCapError{Reason: "sealed transcript chunk exceeds backlog cap and one-chunk allowance"}
	}
	if sourceCommit != nil {
		entries, total, err := b.entriesLocked()
		if err != nil {
			return err
		}
		spoolBytes, err := b.sdkSpoolBytesLocked()
		if err != nil {
			return err
		}
		if sourceReleaseBytes > spoolBytes {
			return errors.New("source release credit exceeds current SDK spool size")
		}
		if replaceName != "" {
			for _, entry := range entries {
				if entry.name == replaceName {
					total -= entry.size
					break
				}
			}
		}
		currentTotal := total + spoolBytes
		projectedWithCommitReserve := currentTotal - sourceReleaseBytes + int64(len(encoded)) + sourceCommitStateReserve
		if projectedWithCommitReserve > b.capBytes {
			overshoot := projectedWithCommitReserve - b.capBytes
			if len(entries) != 0 || overshoot > maxTranscriptChunkOvershoot {
				return &BacklogCapError{Reason: "sealed transcript chunk exceeds backlog cap after source release and one-chunk allowance"}
			}
		}
	}
	name := replaceName
	if name == "" {
		name = fmt.Sprintf("%020d-%x.json", time.Now().UnixNano(), hashName(encoded))
	}
	tmp, err := os.CreateTemp(b.dir, ".queue-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, filepath.Join(b.dir, name)); err != nil {
		return err
	}
	if dir, err := os.Open(b.dir); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	if sourceCommit != nil {
		return sourceCommit()
	}
	return b.enforceCapLocked(name)
}

func sameUploadIdentity(a, b UploadMetadata) bool {
	return a.SourceID == b.SourceID && a.Trace.TraceSessionID == b.Trace.TraceSessionID && a.Trace.AgentRunID == b.Trace.AgentRunID && a.ChunkSeq == b.ChunkSeq && a.Tail == b.Tail
}

func hashName(b []byte) uint64 {
	var h uint64 = 1469598103934665603
	for _, c := range b {
		h = (h ^ uint64(c)) * 1099511628211
	}
	return h
}

type backlogEntry struct {
	name string
	size int64
	mod  time.Time
}

func (b *DurableBacklog) entriesLocked() ([]backlogEntry, int64, error) {
	files, err := os.ReadDir(b.dir)
	if err != nil {
		return nil, 0, err
	}
	var entries []backlogEntry
	var total int64
	for _, f := range files {
		if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
			continue
		}
		info, err := f.Info()
		if err != nil {
			return nil, 0, err
		}
		entries = append(entries, backlogEntry{f.Name(), info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].mod.Equal(entries[j].mod) {
			return entries[i].name < entries[j].name
		}
		return entries[i].mod.Before(entries[j].mod)
	})
	return entries, total, nil
}
func (b *DurableBacklog) enforceCapLocked(protectedName string) error {
	entries, total, err := b.entriesLocked()
	if err != nil {
		return err
	}
	spoolBytes, err := b.sdkSpoolBytesLocked()
	if err != nil {
		return err
	}
	total += spoolBytes
	for _, e := range entries {
		if total <= b.capBytes {
			break
		}
		if e.name == protectedName {
			continue
		}
		if err := os.Remove(filepath.Join(b.dir, e.name)); err != nil {
			return err
		}
		total -= e.size
		b.recordDropLocked("backlog_overflow", 1)
	}
	if total > b.capBytes {
		return &BacklogCapError{Reason: "newly sealed transcript chunk retained but backlog remains over cap"}
	}
	return nil
}

// CanonicalReferences reports IDs referenced by pending SDK source and sealed
// backlog data. It returns an error on malformed or unreadable data; callers
// must not prune registry entries when this scan fails. An incomplete reference
// scan could erase a still-active run/session mapping and permit a later flush
// to bind that tenant's transcript to a different canonical identity.
func (b *DurableBacklog) CanonicalReferences(ctx context.Context) (keiruntime.CanonicalRegistryReferences, error) {
	references := keiruntime.CanonicalRegistryReferences{Sessions: make(map[string]struct{}), Runs: make(map[string]struct{})}
	b.mu.Lock()
	defer b.mu.Unlock()
	sdkDir := filepath.Join(b.dir, "sdk")
	files, err := os.ReadDir(sdkDir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return references, err
	}
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return references, err
		}
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		f, err := os.Open(filepath.Join(sdkDir, file.Name()))
		if err != nil {
			return references, err
		}
		reader := bufio.NewReaderSize(f, 64<<10)
		for {
			line, _, readErr := readPushLine(reader, keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
			if len(line) > 0 {
				var entry pushSourceEntry
				var record Record
				if json.Unmarshal(line, &entry) != nil || json.Unmarshal(entry.Record, &record) != nil {
					f.Close()
					return references, errors.New("cannot safely prune canonical IDs while SDK source data is malformed")
				}
				var trace traceref.TraceRef
				if json.Unmarshal(record.Trace, &trace) != nil || trace.Validate() != nil {
					f.Close()
					return references, errors.New("cannot safely prune canonical IDs while SDK trace data is malformed")
				}
				references.Sessions[trace.TraceSessionID.String()] = struct{}{}
				references.Runs[trace.AgentRunID.String()] = struct{}{}
				if trace.ParentAgentRunID != nil {
					references.Runs[trace.ParentAgentRunID.String()] = struct{}{}
				}
				if trace.SpawnedByAgentRunID != nil {
					references.Runs[trace.SpawnedByAgentRunID.String()] = struct{}{}
				}
			}
			if readErr == io.EOF {
				break
			}
			if readErr != nil {
				f.Close()
				return references, readErr
			}
		}
		if err := f.Close(); err != nil {
			return references, err
		}
	}
	entries, _, err := b.entriesLocked()
	if err != nil {
		return references, err
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return references, err
		}
		data, err := os.ReadFile(filepath.Join(b.dir, entry.name))
		if err != nil {
			return references, err
		}
		var item UploadItem
		if json.Unmarshal(data, &item) != nil || ValidateSealedUpload(item) != nil {
			return references, errors.New("cannot safely prune canonical IDs while sealed backlog data is corrupt")
		}
		references.Sessions[item.Metadata.Trace.TraceSessionID.String()] = struct{}{}
		references.Runs[item.Metadata.Trace.AgentRunID.String()] = struct{}{}
	}
	return references, nil
}

func (b *DurableBacklog) sdkSpoolBytesLocked() (int64, error) {
	files, err := os.ReadDir(filepath.Join(b.dir, "sdk"))
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var total int64
	for _, file := range files {
		if file.IsDir() || file.Name() == "replay-hmac.key" {
			continue
		}
		info, err := file.Info()
		if err != nil {
			return 0, err
		}
		total += info.Size()
	}
	return total, nil
}

func (b *DurableBacklog) Oldest() (UploadItem, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	entries, _, err := b.entriesLocked()
	if err != nil {
		return UploadItem{}, "", err
	}
	if len(entries) == 0 {
		return UploadItem{}, "", os.ErrNotExist
	}
	for _, entry := range entries {
		path := filepath.Join(b.dir, entry.name)
		data, err := os.ReadFile(path)
		if err != nil {
			return UploadItem{}, "", err
		}
		var item UploadItem
		decodeErr := json.Unmarshal(data, &item)
		if decodeErr == nil {
			decodeErr = ValidateSealedUpload(item)
		}
		if decodeErr != nil {
			if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
				return UploadItem{}, "", fmt.Errorf("quarantine corrupt durable transcript backlog item: %w", removeErr)
			}
			if err := syncDirectory(b.dir); err != nil {
				return UploadItem{}, "", fmt.Errorf("sync transcript backlog quarantine: %w", err)
			}
			b.recordDropLocked("corrupt_backlog_item", 1)
			continue
		}
		return item, path, nil
	}
	return UploadItem{}, "", os.ErrNotExist
}
func (b *DurableBacklog) Remove(path string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if filepath.Dir(path) != b.dir {
		return errors.New("backlog path is outside queue directory")
	}
	return os.Remove(path)
}

// DiscardStaleTranscriptCapture adapts the durable queue to the heartbeat
// coordinator's disable/purge fence. Enabled epochs preserve queued chunks.
func (b *DurableBacklog) DiscardStaleTranscriptCapture(ctx context.Context, cfg keiruntime.TranscriptCaptureConfig) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if cfg.State != keiruntime.TranscriptCaptureEnabled && cfg.State != keiruntime.TranscriptCaptureDisabled && cfg.State != keiruntime.TranscriptCapturePurging {
		return errors.New("unknown transcript capture state cannot fence backlog")
	}
	if cfg.Epoch == 0 {
		return errors.New("transcript capture epoch is required to fence backlog")
	}
	if b.lastFenceKnown && b.lastFenceState == cfg.State && b.lastFenceEpoch == cfg.Epoch {
		return nil
	}
	if cfg.State != keiruntime.TranscriptCaptureEnabled {
		var cleanupErrs []error
		entries, _, err := b.entriesLocked()
		if err != nil {
			cleanupErrs = append(cleanupErrs, err)
		} else {
			for _, entry := range entries {
				if err := ctx.Err(); err != nil {
					cleanupErrs = append(cleanupErrs, err)
					break
				}
				if err := os.Remove(filepath.Join(b.dir, entry.name)); err != nil && !errors.Is(err, os.ErrNotExist) {
					cleanupErrs = append(cleanupErrs, fmt.Errorf("remove transcript backlog item %s: %w", entry.name, err))
					continue
				}
				b.recordDropLocked("disabled", 1)
			}
		}
		if err := b.purgeSDKSpoolLocked(ctx, cfg); err != nil {
			cleanupErrs = append(cleanupErrs, err)
		}
		if len(cleanupErrs) != 0 {
			return errors.Join(cleanupErrs...)
		}
		if err := syncDirectory(b.dir); err != nil {
			return fmt.Errorf("sync transcript backlog cleanup: %w", err)
		}
		b.lastFenceKnown, b.lastFenceState, b.lastFenceEpoch = true, cfg.State, cfg.Epoch
		return nil
	}
	entries, _, err := b.entriesLocked()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(b.dir, entry.name)
		remove := cfg.State != keiruntime.TranscriptCaptureEnabled
		if !remove {
			data, readErr := os.ReadFile(path)
			if readErr != nil {
				return readErr
			}
			var item UploadItem
			decodeErr := json.Unmarshal(data, &item)
			if decodeErr == nil {
				decodeErr = ValidateSealedUpload(item)
			}
			if decodeErr != nil {
				if removeErr := os.Remove(path); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
					return fmt.Errorf("quarantine corrupt transcript backlog during epoch fence: %w", removeErr)
				}
				if err := syncDirectory(b.dir); err != nil {
					return fmt.Errorf("sync transcript backlog quarantine during epoch fence: %w", err)
				}
				b.recordDropLocked("corrupt_backlog_item", 1)
				continue
			}
			remove = item.Metadata.CaptureEpoch != cfg.Epoch
		}
		if remove {
			if err := os.Remove(path); err != nil {
				return err
			}
			b.recordDropLocked("stale_epoch", 1)
		}
	}
	if err := b.fenceSDKSpoolLocked(ctx, cfg); err != nil {
		return err
	}
	b.lastFenceKnown, b.lastFenceState, b.lastFenceEpoch = true, cfg.State, cfg.Epoch
	return nil
}

// purgeSDKSpoolLocked attempts cleanup independently for every run. Corrupt or
// missing cursor state never blocks plaintext removal; when its high-water mark
// cannot be trusted, a closed max-sequence tombstone prevents replay under a
// later enabled epoch. Any filesystem failure is returned so the coordinator
// does not acknowledge the cleanup fence.
func (b *DurableBacklog) purgeSDKSpoolLocked(ctx context.Context, cfg keiruntime.TranscriptCaptureConfig) error {
	dir := filepath.Join(b.dir, "sdk")
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	runs := make(map[string]bool)
	for _, file := range files {
		name := file.Name()
		for _, suffix := range []string{".jsonl", ".cursor.json", ".checkpoint.json", ".jsonl.compact.tmp", ".jsonl.compact.bak"} {
			if strings.HasSuffix(name, suffix) {
				runs[strings.TrimSuffix(name, suffix)] = true
				break
			}
		}
	}
	var cleanupErrs []error
	for runID := range runs {
		if err := ctx.Err(); err != nil {
			cleanupErrs = append(cleanupErrs, err)
			break
		}
		cursor, found, cursorErr := loadFenceCursorState(dir, runID)
		if cursorErr == nil && found && cursor.Closed {
			noSource := true
			for _, path := range []string{
				filepath.Join(dir, runID+".jsonl"),
				filepath.Join(dir, runID+".jsonl.compact.tmp"),
				filepath.Join(dir, runID+".jsonl.compact.bak"),
			} {
				if _, err := os.Lstat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
					noSource = false
					break
				}
			}
			if noSource {
				if len(cursor.ReplayDigests) > 0 {
					cursor.ReplayDigests = nil
					if err := writePushCursorFiles(dir, runID, cursor); err != nil {
						cleanupErrs = append(cleanupErrs, fmt.Errorf("clear replay fingerprints from closed SDK barrier %s: %w", runID, err))
					}
				}
				continue
			}
		}
		if cursorErr != nil || !found {
			cursor = pushSourceCursor{Epoch: cfg.Epoch, LastAcceptedRecordSeq: ^uint64(0), LastSealedRecordSeq: ^uint64(0), Closed: true}
		} else {
			wasExplicitlyClosed := cursor.Closed && !cursor.IdleClosed
			cursor.Epoch, cursor.Offset = cfg.Epoch, 0
			cursor.ReplayDigests = nil
			cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
			cursor.CanonicalWaitStartedAt, cursor.CanonicalWaitAttempts = time.Time{}, 0
			cursor.IdleRetiring = false
			cursor.Closed, cursor.IdleClosed = wasExplicitlyClosed, false
		}
		for _, path := range []string{
			filepath.Join(dir, runID+".jsonl"),
			filepath.Join(dir, runID+".jsonl.compact.tmp"),
			filepath.Join(dir, runID+".jsonl.compact.bak"),
		} {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				cleanupErrs = append(cleanupErrs, fmt.Errorf("remove SDK transcript source %s: %w", path, err))
			}
		}
		if err := writePushCursorFiles(dir, runID, cursor); err != nil {
			cleanupErrs = append(cleanupErrs, fmt.Errorf("persist SDK transcript purge barrier for %s: %w", runID, err))
		}
		b.recordDropLocked("disabled", 1)
	}
	if err := syncDirectory(dir); err != nil {
		cleanupErrs = append(cleanupErrs, fmt.Errorf("sync SDK transcript purge: %w", err))
	}
	return errors.Join(cleanupErrs...)
}

func (b *DurableBacklog) quarantineCorruptSDKRun(dir, runID string, epoch uint64, reason string) error {
	for _, path := range []string{
		filepath.Join(dir, runID+".jsonl"),
		filepath.Join(dir, runID+".jsonl.compact.tmp"),
		filepath.Join(dir, runID+".jsonl.compact.bak"),
	} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	cursor := pushSourceCursor{Epoch: epoch, LastAcceptedRecordSeq: ^uint64(0), LastSealedRecordSeq: ^uint64(0), Closed: true}
	if err := writePushCursorFiles(dir, runID, cursor); err != nil {
		return err
	}
	if err := syncDirectory(dir); err != nil {
		return err
	}
	b.recordDropLocked(reason, 1)
	return nil
}

// repairSDKTornTail truncates an incomplete final JSONL record. Complete
// malformed lines remain for the bounded processor to quarantine.
func repairSDKTornTail(path string) (bool, error) {
	file, err := os.OpenFile(path, os.O_RDWR, 0600)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	var last [1]byte
	if _, err := file.ReadAt(last[:], info.Size()-1); err != nil {
		return false, err
	}
	if last[0] == '\n' {
		return false, nil
	}
	buffer := make([]byte, 64<<10)
	position, truncateAt := info.Size(), int64(0)
	for position > 0 {
		size := int64(len(buffer))
		if position < size {
			size = position
		}
		position -= size
		if _, err := file.ReadAt(buffer[:size], position); err != nil {
			return false, err
		}
		if i := bytes.LastIndexByte(buffer[:size], '\n'); i >= 0 {
			truncateAt = position + int64(i) + 1
			break
		}
	}
	if err := file.Truncate(truncateAt); err != nil {
		return false, err
	}
	if err := file.Sync(); err != nil {
		return false, err
	}
	return true, nil
}

// fenceSDKSpoolLocked removes stale source records for enabled snapshots.
func (b *DurableBacklog) fenceSDKSpoolLocked(ctx context.Context, cfg keiruntime.TranscriptCaptureConfig) error {
	dir := filepath.Join(b.dir, "sdk")
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	seenSourceRuns := make(map[string]struct{})
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return err
		}
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".jsonl") {
			continue
		}
		path := filepath.Join(dir, file.Name())
		runID := strings.TrimSuffix(file.Name(), ".jsonl")
		seenSourceRuns[runID] = struct{}{}
		if _, err := repairSDKTornTail(path); err != nil {
			return fmt.Errorf("repair SDK transcript source %s: %w", runID, err)
		}
		cursor, haveCursor, cursorErr := loadFenceCursorState(dir, runID)
		if cursorErr != nil {
			if err := b.quarantineCorruptSDKRun(dir, runID, cfg.Epoch, "corrupt_sdk_checkpoint"); err != nil {
				return fmt.Errorf("quarantine corrupt SDK transcript run %s: %w", runID, err)
			}
			continue
		}
		sameEpochCursor := haveCursor && cursor.Epoch == cfg.Epoch
		input, err := os.Open(path)
		if err != nil {
			return err
		}
		info, err := input.Stat()
		if err != nil {
			input.Close()
			return err
		}
		scanner := bufio.NewScanner(input)
		scanner.Buffer(make([]byte, 64<<10), keiruntime.MaxTranscriptSocketRequestBytes+(64<<10))
		var keep bytes.Buffer
		var dropped int64
		var validDropped bool
		var consumed int64
		for scanner.Scan() {
			line := scanner.Bytes()
			consumed += int64(len(line))
			terminated := consumed < info.Size()
			if terminated {
				consumed++
			}
			var entry struct {
				Epoch uint64 `json:"epoch"`
			}
			if !terminated || !json.Valid(line) || json.Unmarshal(line, &entry) != nil || entry.Epoch == 0 {
				dropped++ // quarantine malformed or torn records without fencing capture.
				continue
			}
			if entry.Epoch != cfg.Epoch {
				validDropped = true
			}
			if entry.Epoch == cfg.Epoch {
				keep.Write(line)
				keep.WriteByte('\n')
			} else {
				dropped++
			}
		}
		scanErr := scanner.Err()
		closeErr := input.Close()
		if scanErr != nil {
			return scanErr
		}
		if closeErr != nil {
			return closeErr
		}
		if !haveCursor && info.Size() == 0 {
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if dropped > 0 {
				b.recordDropLocked("malformed_source_record", dropped)
			}
			continue
		}
		if dropped == 0 {
			if haveCursor && !sameEpochCursor {
				cursor.Epoch, cursor.Offset = cfg.Epoch, 0
				cursor.ReplayDigests = nil
				cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
				cursor.CanonicalWaitStartedAt, cursor.CanonicalWaitAttempts = time.Time{}, 0
				cursor.IdleRetiring = false
				cursor.Closed, cursor.IdleClosed = false, false
				if err := writePushCursorFiles(dir, runID, cursor); err != nil {
					return err
				}
			}
			continue
		}
		if sameEpochCursor {
			if validDropped {
				return errors.New("SDK source contains stale-epoch records despite a current checkpoint")
			}
			// Keep malformed/torn bytes for the source processor's bounded repair
			// path; rewriting here could invalidate the durable cursor offset.
			continue
		}
		if !haveCursor && validDropped {
			for _, candidate := range []string{path, path + ".compact.tmp", path + ".compact.bak"} {
				if err := os.Remove(candidate); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			cursor = pushSourceCursor{Epoch: cfg.Epoch, LastAcceptedRecordSeq: ^uint64(0), LastSealedRecordSeq: ^uint64(0), Closed: true}
			if err := writePushCursorFiles(dir, runID, cursor); err != nil {
				return err
			}
			b.recordDropLocked("stale_epoch", dropped)
			continue
		}
		if keep.Len() > 0 && haveCursor {
			return errors.New("mixed SDK source epochs require a safe checkpointed rewrite")
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		for _, suffix := range []string{".compact.tmp", ".compact.bak"} {
			if err := os.Remove(path + suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if !haveCursor {
			cursor = pushSourceCursor{Epoch: cfg.Epoch}
		}
		cursor.Epoch, cursor.Offset = cfg.Epoch, 0
		cursor.ReplayDigests = nil
		cursor.LastTailRecordSeq, cursor.LastTailUploadAt = 0, time.Time{}
		cursor.CanonicalWaitStartedAt, cursor.CanonicalWaitAttempts = time.Time{}, 0
		cursor.IdleRetiring = false
		cursor.Closed, cursor.IdleClosed = false, false
		if err := writePushCursorFiles(dir, runID, cursor); err != nil {
			return err
		}
		reason := "stale_epoch"
		if !validDropped {
			reason = "malformed_source_record"
		}
		b.recordDropLocked(reason, dropped)
	}
	for _, file := range files {
		if file.IsDir() || !strings.HasSuffix(file.Name(), ".checkpoint.json") {
			continue
		}
		runID := strings.TrimSuffix(file.Name(), ".checkpoint.json")
		if _, hasSource := seenSourceRuns[runID]; hasSource {
			continue
		}
		if _, _, err := loadFenceCursorState(dir, runID); err != nil {
			if err := b.quarantineCorruptSDKRun(dir, runID, cfg.Epoch, "corrupt_sdk_checkpoint"); err != nil {
				return fmt.Errorf("quarantine corrupt SDK transcript checkpoint %s: %w", runID, err)
			}
		}
	}
	// Closed replay barriers have no plaintext source to fence. Keep their
	// durable epoch/high-water state unchanged and rebase only when a new
	// accepted record actually resumes an idle-closed run.
	return syncDirectory(dir)
}

func (b *DurableBacklog) DiscardAll(reason string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	entries, _, err := b.entriesLocked()
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if err := os.Remove(filepath.Join(b.dir, entry.name)); err != nil {
			return err
		}
		b.recordDropLocked(reason, 1)
	}
	return nil
}

// RecordDrop records countable loss accounting even when no external lifecycle
// exporter is configured. The optional callback is an additional sink.
func (b *DurableBacklog) RecordDrop(reason string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.recordDropLocked(reason, 1)
}

func (b *DurableBacklog) recordDropLocked(reason string, count int64) {
	if b.dropCounts == nil {
		b.dropCounts = make(map[string]int64)
	}
	b.dropCounts[reason] += count
	if b.dropped != nil {
		b.dropped(reason, count)
	}
}

func (b *DurableBacklog) DropCounts() map[string]int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	counts := make(map[string]int64, len(b.dropCounts))
	for reason, count := range b.dropCounts {
		counts[reason] = count
	}
	return counts
}

func (b *DurableBacklog) Bytes() (int64, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, n, err := b.entriesLocked()
	if err != nil {
		return 0, err
	}
	spoolBytes, err := b.sdkSpoolBytesLocked()
	return n + spoolBytes, err
}

// PendingSealedItems reports the number of uploadable durable items.
func (b *DurableBacklog) PendingSealedItems() (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	entries, _, err := b.entriesLocked()
	return len(entries), err
}

// SealedQueueState reports the number of uploadable items and whether their
// combined durable footprint with SDK sources is over cap.
func (b *DurableBacklog) SealedQueueState() (queued int, overCap bool, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	entries, queueBytes, err := b.entriesLocked()
	if err != nil {
		return 0, false, err
	}
	spoolBytes, err := b.sdkSpoolBytesLocked()
	if err != nil {
		return 0, false, err
	}
	return len(entries), queueBytes+spoolBytes > b.capBytes, nil
}

// EffectiveSettings are refreshed solely by successful heartbeat snapshots.
// Unknown capture prevents upload; explicit disabled capture drops backlog.
type EffectiveSettings struct {
	Known          bool
	Enabled        bool
	Epoch          uint64
	BytesPerMinute int64
	BurstBytes     int64
	FlushTimeout   time.Duration
}

// SettingsFromHeartbeat converts only a validated, live heartbeat snapshot to
// uploader settings. Missing or stale snapshots remain unknown and fail closed.
func SettingsFromHeartbeat(cfg keiruntime.TranscriptCaptureConfig, now time.Time) EffectiveSettings {
	if cfg.State != keiruntime.TranscriptCaptureEnabled && cfg.State != keiruntime.TranscriptCaptureDisabled && cfg.State != keiruntime.TranscriptCapturePurging {
		return EffectiveSettings{}
	}
	if cfg.Epoch == 0 || !cfg.ExpiresAt.After(now) {
		return EffectiveSettings{}
	}
	return EffectiveSettings{Known: true, Enabled: cfg.State == keiruntime.TranscriptCaptureEnabled, Epoch: cfg.Epoch, BytesPerMinute: DefaultTranscriptBudget, BurstBytes: DefaultTranscriptBurst, FlushTimeout: DefaultTranscriptFlush}
}

// NewHeartbeatUploader requires both isolation gates and binds settings to the
// runtime's validated heartbeat snapshot. Missing dependencies fail at construction.
func NewHeartbeatUploader(backlog *DurableBacklog, transport UploadTransport, coordinator *keiruntime.TranscriptCaptureCoordinator, canonical CanonicalSession, audit AuditYield) (*Uploader, error) {
	if backlog == nil || transport == nil || coordinator == nil || canonical == nil || audit == nil {
		return nil, errors.New("transcript uploader requires backlog, transport, heartbeat, canonical-session and audit-yield dependencies")
	}
	return &Uploader{Backlog: backlog, Transport: transport, Canonical: canonical, Audit: audit, Settings: func() EffectiveSettings {
		return SettingsFromHeartbeat(coordinator.Snapshot(), time.Now())
	}}, nil
}

type CanonicalSession interface {
	IsCanonicalSession(context.Context, string) (bool, error)
}
type AuditYield interface {
	BeginTranscriptBatch(context.Context) (release func(), admitted bool, err error)
}
type DropCounter func(reason string, count int64)

type Uploader struct {
	Backlog   *DurableBacklog
	Transport UploadTransport
	Canonical CanonicalSession
	Audit     AuditYield
	Settings  func() EffectiveSettings
	Drop      DropCounter
	Now       func() time.Time
	Sleep     func(context.Context, time.Duration) error
	mu        sync.Mutex
	tokens    float64
	last      time.Time
	failures  int
}

// Run owns the uploader scan loop. Call it in its own goroutine; it has no
// shared authorize locks or HTTP client. Scans use the contract's ±50% jitter.
func (u *Uploader) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 {
		interval = DefaultTranscriptScan
	}
	for {
		if err := u.Flush(ctx); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
			return err
		}
		jitter := time.Duration(float64(interval) * (rand.Float64() - 0.5))
		timer := time.NewTimer(interval + jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// Flush runs independently of authorize and uploads only canonical-session
// chunks while the audit spool has room. On deadline, unsent durable entries remain.
func (u *Uploader) Flush(ctx context.Context) error {
	if u.Backlog == nil || u.Transport == nil || u.Settings == nil {
		return errors.New("transcript uploader is not configured")
	}
	if u.Canonical == nil {
		return errors.New("canonical-session gate unavailable; refusing transcript upload")
	}
	if u.Audit == nil {
		return errors.New("audit-spool gate unavailable; refusing transcript upload")
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		settings := u.Settings()
		if !settings.Known {
			return nil
		}
		if !settings.Enabled {
			return u.Backlog.DiscardAll("disabled")
		}
		item, path, err := u.Backlog.Oldest()
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := ValidateSealedUpload(item); err != nil {
			return fmt.Errorf("invalid durable sealed transcript chunk: %w", err)
		}
		canonical, err := u.Canonical.IsCanonicalSession(ctx, item.Metadata.Trace.TraceSessionID.String())
		if err != nil {
			return fmt.Errorf("canonical-session gate unavailable: %w", err)
		}
		if !canonical {
			return nil
		}
		releaseBatch, admitted, err := u.Audit.BeginTranscriptBatch(ctx)
		if err != nil {
			return fmt.Errorf("audit-spool yield gate unavailable: %w", err)
		}
		if !admitted {
			return nil
		}
		if releaseBatch == nil {
			return errors.New("audit-spool yield gate returned no batch release")
		}
		if !u.takeBudget(settings, int64(len(item.Ciphertext))) {
			releaseBatch()
			return nil
		}
		resp, err := u.Transport.BatchCreate(ctx, []UploadItem{item})
		releaseBatch()
		if err != nil {
			var httpErr *UploadHTTPError
			if errors.As(err, &httpErr) && httpErr.StatusCode == http.StatusForbidden {
				return u.Backlog.DiscardAll("disabled")
			}
			wait := u.retryDelay(err)
			if sleepErr := u.sleep(ctx, wait); sleepErr != nil {
				return sleepErr
			}
			continue
		}
		if len(resp.Results) != 1 || resp.Results[0].Index != 0 {
			return errors.New("transcript batchCreate response index/count mismatch")
		}
		result := resp.Results[0]
		if result.Status == "rejected" && (result.Reason == "" || (result.Retry != "NONE" && result.Retry != "LATER")) {
			return errors.New("invalid transcript rejected result: reason and retry disposition are required")
		}
		switch result.Status {
		case "created", "duplicate", "replaced_tail", "stale_tail":
			if err := u.Backlog.Remove(path); err != nil {
				return err
			}
			u.failures = 0
		case "rejected":
			if result.Retry == "LATER" {
				wait := u.retryDelay(nil)
				if err := u.sleep(ctx, wait); err != nil {
					return err
				}
				continue
			}
			if result.Retry != "NONE" {
				return fmt.Errorf("invalid transcript retry disposition %q", result.Retry)
			}
			reason := dropReason(result.Reason)
			u.Backlog.RecordDrop(reason)
			if u.Drop != nil {
				u.Drop(reason, 1)
			}
			if err := u.Backlog.Remove(path); err != nil {
				return err
			}
		default:
			return fmt.Errorf("invalid transcript batchCreate status %q", result.Status)
		}
	}
}

func dropReason(reason string) string {
	switch reason {
	case "TRANSCRIPT_CAPTURE_FLAG_OFF", "TRANSCRIPT_CAPTURE_NOT_ENTITLED", "TRANSCRIPT_CAPTURE_NOT_ENABLED":
		return "disabled"
	case "RECIPIENT_KEY_UNKNOWN", "RECIPIENT_NOT_PQ", "NO_RECIPIENT":
		return "no_recipient"
	default:
		return "upload_rejected"
	}
}
func (u *Uploader) takeBudget(s EffectiveSettings, n int64) bool {
	now := time.Now()
	if u.Now != nil {
		now = u.Now()
	}
	perMin, burst := s.BytesPerMinute, s.BurstBytes
	if perMin <= 0 {
		perMin = DefaultTranscriptBudget
	}
	if burst <= 0 {
		burst = DefaultTranscriptBurst
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.last.IsZero() {
		u.tokens = float64(burst)
		u.last = now
	}
	elapsed := now.Sub(u.last).Seconds()
	if elapsed > 0 {
		u.tokens += elapsed * float64(perMin) / 60
		if u.tokens > float64(burst) {
			u.tokens = float64(burst)
		}
		u.last = now
	}
	if float64(n) > u.tokens {
		return false
	}
	u.tokens -= float64(n)
	return true
}
func (u *Uploader) retryDelay(err error) time.Duration {
	var he *UploadHTTPError
	if errors.As(err, &he) && he.RetryAfter != "" {
		if d, ok := ParseRetryAfterSeconds(he.RetryAfter); ok {
			return d
		}
		if t, e := http.ParseTime(he.RetryAfter); e == nil {
			d := time.Until(t)
			if d < 0 {
				return 0
			}
			return d
		}
	}
	if u.failures < 0 {
		u.failures = 0
	}
	d := 30 * time.Second
	for i := 0; i < u.failures && d < 30*time.Minute; i++ {
		d *= 2
	}
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	u.failures++
	return d
}
func (u *Uploader) sleep(ctx context.Context, d time.Duration) error {
	if u.Sleep != nil {
		return u.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// ShutdownFlush bounds the final attempt independently of the caller's context.
func (u *Uploader) ShutdownFlush(parent context.Context, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = DefaultTranscriptFlush
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return u.Flush(ctx)
}

// ParseRetryAfterSeconds is exposed for wire-contract tests and accepts only
// non-negative integer seconds, as defined by HTTP Retry-After delta-seconds.
func ParseRetryAfterSeconds(value string) (time.Duration, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	if n > int64((1<<63-1)/int64(time.Second)) {
		return time.Duration(1<<63 - 1), true
	}
	return time.Duration(n) * time.Second, true
}

// Ensure a sealed envelope is used to construct queue entries; this helper
// rejects malformed/unsigned objects before they can enter durable storage.
func ValidateSealedUpload(item UploadItem) error {
	m := item.Metadata
	if err := m.Trace.Validate(); err != nil {
		return fmt.Errorf("invalid transcript TraceRef: %w", err)
	}
	env, err := seal.Parse(item.Ciphertext)
	if err != nil {
		return err
	}
	if m.RecordCount < 1 || m.RecordCount > MaxChunkRecords || m.PlainBytes < 1 || m.PlainBytes > MaxChunkBytes || m.FirstRecordSeq == 0 || m.LastRecordSeq < m.FirstRecordSeq || m.HarnessKind == "" || m.PipelineVersion == "" || m.CaptureEpoch == 0 {
		return errors.New("transcript metadata is incomplete or out of bounds")
	}
	if m.FirstObservedAt != nil && m.LastObservedAt != nil && m.LastObservedAt.Before(*m.FirstObservedAt) {
		return errors.New("transcript metadata observed-at range is reversed")
	}
	for reason, count := range m.Redactions {
		if reason == "" || count < 0 {
			return errors.New("transcript redaction metadata is invalid")
		}
	}
	binding := env.Header.Binding
	if binding.AgentRunID != m.Trace.AgentRunID.String() || binding.TraceSessionID != m.Trace.TraceSessionID.String() || binding.SourceID != m.SourceID || binding.ChunkSeq != m.ChunkSeq || binding.FirstRecordSeq != m.FirstRecordSeq || binding.LastRecordSeq != m.LastRecordSeq || binding.Tail != m.Tail || binding.ContentDigest != m.ContentDigest {
		return errors.New("transcript metadata does not match sealed binding")
	}
	ids := make([]string, len(env.Header.Wraps))
	for i, w := range env.Header.Wraps {
		ids[i] = w.KeyID
	}
	if len(ids) != len(item.Metadata.RecipientKeyIDs) {
		return errors.New("transcript recipient metadata does not match sealed wraps")
	}
	for i := range ids {
		if ids[i] != item.Metadata.RecipientKeyIDs[i] {
			return errors.New("transcript recipient metadata does not match sealed wraps")
		}
	}
	return nil
}

var _ = strconv.IntSize
