// Package transcript implements deterministic transcript chunking and sealing.
// It deliberately does not upload chunks or own a socket/session lifecycle.
package transcript

import (
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

const (
	PipelineVersion = "chunker=1;redactor=3"
	MaxChunkRecords = 2000
	MaxChunkBytes   = 4 << 20
	MaxRecordBytes  = 2 << 20
)

// Record is the stable C2 transcript envelope. ObservedAt must be nil when the
// native source did not provide a timestamp; no read-time fallback is allowed.
type Record struct {
	V              int             `json:"v"`
	Trace          json.RawMessage `json:"trace"`
	SourceID       string          `json:"source_id"`
	RecordSeq      uint64          `json:"record_seq"`
	ObservedAt     *string         `json:"observed_at"`
	HarnessKind    string          `json:"harness_kind"`
	Role           string          `json:"role"`
	Kind           string          `json:"kind"`
	ToolName       string          `json:"tool_name,omitempty"`
	ToolUseID      string          `json:"tool_use_id,omitempty"`
	Native         json.RawMessage `json:"native"`
	TruncatedBytes int64           `json:"truncated_bytes,omitempty"`
}

// Chunk contains deterministic JSONL plaintext and its stable HMAC digest.
// Tail marks the final partial chunk; session end never changes this boundary.
type Chunk struct {
	Records        []Record
	Plaintext      []byte
	ContentDigest  string
	FirstRecordSeq uint64
	LastRecordSeq  uint64
	AgentRunID     string
	Tail           bool
}

type traceRef struct {
	AgentRunID string `json:"agent_run_id"`
}

func runID(record Record) (string, error) {
	var trace traceRef
	if !json.Valid(record.Trace) {
		return "", errors.New("transcript record has invalid trace")
	}
	if err := json.Unmarshal(record.Trace, &trace); err != nil || trace.AgentRunID == "" {
		return "", errors.New("transcript record has no agent_run_id")
	}
	return trace.AgentRunID, nil
}

// ContentDigest returns the workspace-keyed digest specified by ADR-055.
func ContentDigest(key []byte, keyID string, plaintext []byte) (string, error) {
	if len(key) == 0 || keyID == "" {
		return "", errors.New("transcript digest key and key ID are required")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(plaintext)
	return "hmac-sha256:" + keyID + ":" + hex.EncodeToString(mac.Sum(nil)), nil
}

// ChunkRecords deterministically emits full chunks at the record/byte/run
// boundaries. The trailing partial chunk is marked as a replaceable tail.
func ChunkRecords(records []Record, digestKey []byte, digestKeyID string) ([]Chunk, error) {
	if len(records) > 0 && (len(digestKey) == 0 || digestKeyID == "") {
		return nil, errors.New("transcript digest key and key ID are required")
	}
	if len(records) == 0 {
		return nil, nil
	}
	var chunks []Chunk
	var pending []Record
	var pendingBytes int
	var pendingRun string
	flush := func(tail bool) error {
		if len(pending) == 0 {
			return nil
		}
		plain := make([]byte, 0, pendingBytes)
		for _, record := range pending {
			line, err := json.Marshal(record)
			if err != nil {
				return fmt.Errorf("encode transcript record: %w", err)
			}
			plain = append(plain, line...)
			plain = append(plain, '\n')
		}
		digest, err := ContentDigest(digestKey, digestKeyID, plain)
		if err != nil {
			return err
		}
		chunks = append(chunks, Chunk{Records: append([]Record(nil), pending...), Plaintext: plain, ContentDigest: digest, FirstRecordSeq: pending[0].RecordSeq, LastRecordSeq: pending[len(pending)-1].RecordSeq, AgentRunID: pendingRun, Tail: tail})
		pending, pendingBytes, pendingRun = nil, 0, ""
		return nil
	}
	for _, record := range records {
		if record.RecordSeq == 0 || !json.Valid(record.Native) {
			return nil, errors.New("transcript record requires sequence and valid native JSON")
		}
		run, err := runID(record)
		if err != nil {
			return nil, err
		}
		line, err := json.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("encode transcript record: %w", err)
		}
		size := len(line) + 1
		if size > MaxRecordBytes {
			return nil, errors.New("transcript record exceeds 2 MiB; truncate it before chunking")
		}
		if len(pending) > 0 && run != pendingRun {
			if err := flush(false); err != nil {
				return nil, err
			}
		}
		if len(pending) > 0 && (len(pending) >= MaxChunkRecords || pendingBytes+size > MaxChunkBytes) {
			if err := flush(false); err != nil {
				return nil, err
			}
		}
		if len(pending) == 0 {
			pendingRun = run
		}
		pending = append(pending, record)
		pendingBytes += size
	}
	if err := flush(true); err != nil {
		return nil, err
	}
	return chunks, nil
}

// SealedChunk pairs the sealed bytes with metadata needed by the uploader.
type SealedChunk struct {
	Envelope        seal.Envelope
	PipelineVersion string
	PlainBytes      int
	RecordCount     int
	FirstRecordSeq  uint64
	LastRecordSeq   uint64
}

// Sealer binds the digest and runtime installation signing key to kei-seal.
type Sealer struct {
	PipelineVersion string
	DigestKeyID     string
	DigestKey       []byte
	SignerKeyID     string
	Signer          *mldsa.PrivateKey
}

// Seal seals each deterministic chunk. An empty recipient set intentionally
// returns no output, never plaintext or an unsigned object.
func (s Sealer) Seal(chunks []Chunk, binding seal.Binding, recipients []seal.RecipientPublicKey) ([]SealedChunk, error) {
	if len(recipients) == 0 || len(chunks) == 0 {
		return nil, nil
	}
	if s.PipelineVersion == "" {
		return nil, errors.New("transcript pipeline version is required")
	}
	if s.Signer == nil || s.SignerKeyID == "" {
		return nil, errors.New("registered transcript signing key is required")
	}
	out := make([]SealedChunk, 0, len(chunks))
	for i, chunk := range chunks {
		digest, err := ContentDigest(s.DigestKey, s.DigestKeyID, chunk.Plaintext)
		if err != nil {
			return nil, err
		}
		if chunk.ContentDigest != "" && chunk.ContentDigest != digest {
			return nil, errors.New("transcript chunk digest does not match configured digest key")
		}
		b := binding
		b.AgentRunID = chunk.AgentRunID
		b.ChunkSeq += uint64(i)
		b.FirstRecordSeq = chunk.FirstRecordSeq
		b.LastRecordSeq = chunk.LastRecordSeq
		b.ContentDigest = digest
		b.Tail = chunk.Tail
		envelope, err := seal.Seal(chunk.Plaintext, b, recipients, s.SignerKeyID, s.Signer)
		if err != nil {
			return nil, fmt.Errorf("seal transcript chunk %d: %w", i, err)
		}
		out = append(out, SealedChunk{Envelope: envelope, PipelineVersion: s.PipelineVersion, PlainBytes: len(chunk.Plaintext), RecordCount: len(chunk.Records), FirstRecordSeq: chunk.FirstRecordSeq, LastRecordSeq: chunk.LastRecordSeq})
	}
	return out, nil
}
