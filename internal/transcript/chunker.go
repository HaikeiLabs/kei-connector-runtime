// Package transcript implements deterministic transcript chunking and sealing.
// It deliberately does not upload chunks or own a socket/session lifecycle.
package transcript

import (
	"bytes"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
	"github.com/HaikeiLabs/kei-connector-runtime/transcripts"
)

const (
	PipelineVersion     = "chunker=1;redactor=3"
	MaxChunkRecords     = 2000
	MaxBatchRecords     = 15_000
	MaxChunkBytes       = 4 << 20
	MaxRecordBytes      = 2 << 20
	MaxRecordInputBytes = MaxRecordBytes / 4
	MaxBatchBytes       = MaxChunkBytes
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
// Tail marks a partial final chunk; session end never changes this boundary.
type Chunk struct {
	Records        []Record
	Plaintext      []byte
	ContentDigest  string
	FirstRecordSeq uint64
	LastRecordSeq  uint64
	AgentRunID     string
	SourceID       string
	TraceSessionID string
	Tail           bool
}

type traceRef struct {
	TraceSessionID string `json:"trace_session_id"`
	AgentRunID     string `json:"agent_run_id"`
}

func recordTrace(record Record) (traceRef, error) {
	var trace traceRef
	decoder := json.NewDecoder(bytes.NewReader(record.Trace))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return trace, errors.New("transcript record has invalid trace object")
	}
	seen := make(map[string]bool, 2)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return trace, errors.New("transcript record has invalid trace object")
		}
		key, ok := keyToken.(string)
		if !ok {
			return trace, errors.New("transcript record has invalid trace object")
		}
		for _, field := range []string{"trace_session_id", "agent_run_id"} {
			// encoding/json matches struct fields case-insensitively when there
			// is no exact match. Reject all aliases before decoding so duplicate
			// variants cannot silently overwrite the binding identity.
			if strings.EqualFold(key, field) {
				if seen[field] {
					return trace, fmt.Errorf("transcript trace contains duplicate %s key", field)
				}
				seen[field] = true
			}
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return trace, errors.New("transcript record has invalid trace object")
		}
	}
	if _, err := decoder.Token(); err != nil {
		return trace, errors.New("transcript record has invalid trace object")
	}
	if err := json.Unmarshal(record.Trace, &trace); err != nil || trace.AgentRunID == "" || trace.TraceSessionID == "" {
		return trace, errors.New("transcript record requires trace_session_id and agent_run_id")
	}
	return trace, nil
}

// rawMessageEncodedBound accounts for json.Marshal's HTML and JavaScript-safe
// escaping of RawMessage. '<', '>', and '&' expand by five bytes; the UTF-8
// encodings of U+2028 and U+2029 expand from three bytes to six. JSON
// compaction can only reduce the encoded size, so this is a conservative bound.
func rawMessageEncodedBound(raw json.RawMessage) int {
	bound := len(raw)
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '<', '>', '&':
			bound += 5
		case 0xe2:
			if i+2 < len(raw) && raw[i+1] == 0x80 && (raw[i+2] == 0xa8 || raw[i+2] == 0xa9) {
				bound += 3
				i += 2
			}
		}
	}
	return bound
}

// recordInputBound conservatively bounds json.Marshal(record) before creating
// it. RawMessage accounts for HTML escaping; each byte of a Go string can
// expand to six JSON bytes. The fixed allowance covers field names, punctuation,
// and numeric fields. Callers must keep this estimate <= MaxRecordInputBytes.
func recordInputBound(record Record) int {
	bound := rawMessageEncodedBound(record.Trace) + rawMessageEncodedBound(record.Native) + 256
	for _, value := range []string{record.SourceID, record.HarnessKind, record.Role, record.Kind, record.ToolName, record.ToolUseID} {
		bound += 6 * len(value)
	}
	if record.ObservedAt != nil {
		bound += 6 * len(*record.ObservedAt)
	}
	return bound
}

func redactRecord(record Record) (Record, error) {
	encoded, err := json.Marshal(record)
	if err != nil {
		return Record{}, fmt.Errorf("encode transcript record for redaction: %w", err)
	}
	result := transcripts.RedactTranscript(encoded)
	if result.RuntimeTokenLeak {
		return Record{}, errors.New("transcript redaction detected a runtime-token leak")
	}
	if len(result.Content) > MaxRecordBytes {
		return Record{}, errors.New("redacted transcript record exceeds 2 MiB")
	}
	var redacted Record
	if err := json.Unmarshal(result.Content, &redacted); err != nil {
		return Record{}, fmt.Errorf("redact transcript record: invalid redacted JSON: %w", err)
	}
	return redacted, nil
}

// ContentDigest returns the workspace-keyed digest the transcript spec defines.
func ContentDigest(key []byte, keyID string, plaintext []byte) (string, error) {
	if len(key) == 0 || keyID == "" {
		return "", errors.New("transcript digest key and key ID are required")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(plaintext)
	return "hmac-sha256:" + keyID + ":" + hex.EncodeToString(mac.Sum(nil)), nil
}

// ChunkRecords rejects inputs whose conservative pre-marshal JSON bound exceeds
// MaxRecordInputBytes (512 KiB), including worst-case HTML escaping of
// RawMessage values, then redacts and retains at most MaxBatchBytes (4 MiB) of
// JSONL and MaxBatchRecords records. The field payload retained in
// Records is no larger than its JSONL payload, so both payload copies total at
// most 8 MiB, plus bounded record/slice headers (15,000 records). Per-record
// marshal/redaction starts from at most 512 KiB of conservative encoded input;
// redactor output is explicitly capped at MaxRecordBytes (2 MiB).
func ChunkRecords(records []Record, digestKey []byte, digestKeyID string) ([]Chunk, error) {
	if len(records) > 0 && (len(digestKey) == 0 || digestKeyID == "") {
		return nil, errors.New("transcript digest key and key ID are required")
	}
	if len(records) == 0 {
		return nil, nil
	}
	var chunks []Chunk
	var pending []Record
	var pendingBytes, batchBytes int
	var pendingTrace traceRef
	var pendingSource string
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
		chunks = append(chunks, Chunk{Records: append([]Record(nil), pending...), Plaintext: plain, ContentDigest: digest, FirstRecordSeq: pending[0].RecordSeq, LastRecordSeq: pending[len(pending)-1].RecordSeq, AgentRunID: pendingTrace.AgentRunID, SourceID: pendingSource, TraceSessionID: pendingTrace.TraceSessionID, Tail: tail})
		pending, pendingBytes, pendingTrace, pendingSource = nil, 0, traceRef{}, ""
		return nil
	}
	for recordIndex, rawRecord := range records {
		if recordIndex >= MaxBatchRecords {
			return nil, fmt.Errorf("transcript batch exceeds %d-record bound", MaxBatchRecords)
		}
		if rawRecord.RecordSeq == 0 || !json.Valid(rawRecord.Native) {
			return nil, errors.New("transcript record requires sequence and valid native JSON")
		}
		if !json.Valid(rawRecord.Trace) {
			return nil, errors.New("transcript record has invalid trace")
		}
		if recordInputBound(rawRecord) > MaxRecordInputBytes {
			return nil, fmt.Errorf("transcript record input exceeds %d-byte pre-marshal bound", MaxRecordInputBytes)
		}
		if _, err := recordTrace(rawRecord); err != nil {
			return nil, err
		}
		record, err := redactRecord(rawRecord)
		if err != nil {
			return nil, err
		}
		trace, err := recordTrace(record)
		if err != nil {
			return nil, err
		}
		if record.SourceID == "" {
			return nil, errors.New("transcript record requires source_id")
		}
		line, err := json.Marshal(record)
		if err != nil {
			return nil, fmt.Errorf("encode transcript record: %w", err)
		}
		size := len(line) + 1
		if size > MaxRecordBytes {
			return nil, errors.New("transcript record exceeds 2 MiB; truncate it before chunking")
		}
		if batchBytes+size > MaxBatchBytes {
			return nil, fmt.Errorf("transcript batch exceeds %d-byte plaintext budget", MaxBatchBytes)
		}
		batchBytes += size
		if len(pending) > 0 && (trace.AgentRunID != pendingTrace.AgentRunID || record.SourceID != pendingSource || trace.TraceSessionID != pendingTrace.TraceSessionID) {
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
			pendingTrace, pendingSource = trace, record.SourceID
		}
		pending = append(pending, record)
		pendingBytes += size
	}
	finalIsFull := len(pending) >= MaxChunkRecords || pendingBytes >= MaxChunkBytes
	if err := flush(!finalIsFull); err != nil {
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
	// Validate the public batch contract before allocating output or signing any
	// chunk. Per-chunk limits alone do not bound caller-constructed batches.
	batchRecords, batchBytes := 0, 0
	var previousLastSeq uint64
	for _, chunk := range chunks {
		if len(chunk.Records) == 0 || len(chunk.Records) > MaxChunkRecords || len(chunk.Plaintext) > MaxChunkBytes {
			return nil, errors.New("transcript chunk exceeds configured record or byte bounds")
		}
		if len(chunk.Records) > MaxBatchRecords-batchRecords {
			return nil, fmt.Errorf("transcript batch exceeds %d-record bound", MaxBatchRecords)
		}
		if len(chunk.Plaintext) > MaxBatchBytes-batchBytes {
			return nil, fmt.Errorf("transcript batch exceeds %d-byte plaintext budget", MaxBatchBytes)
		}
		batchRecords += len(chunk.Records)
		batchBytes += len(chunk.Plaintext)
		if chunk.SourceID != binding.SourceID || chunk.TraceSessionID != binding.TraceSessionID {
			return nil, errors.New("transcript chunk source/session does not match sealing binding")
		}
		if chunk.FirstRecordSeq == 0 || chunk.FirstRecordSeq != chunk.Records[0].RecordSeq || chunk.LastRecordSeq != chunk.Records[len(chunk.Records)-1].RecordSeq {
			return nil, errors.New("transcript chunk sequence range does not match its records")
		}
		if previousLastSeq > 0 && chunk.FirstRecordSeq <= previousLastSeq {
			return nil, errors.New("transcript chunks are not in strictly increasing sequence order for source")
		}
		previousLastSeq = chunk.LastRecordSeq
	}
	if s.Signer == nil || s.SignerKeyID == "" {
		return nil, errors.New("registered transcript signing key is required")
	}
	out := make([]SealedChunk, 0, len(chunks))
	for i, chunk := range chunks {
		if len(chunk.Records) == 0 || len(chunk.Records) > MaxChunkRecords || len(chunk.Plaintext) > MaxChunkBytes {
			return nil, errors.New("transcript chunk exceeds configured record or byte bounds")
		}
		if chunk.SourceID != binding.SourceID || chunk.TraceSessionID != binding.TraceSessionID {
			return nil, errors.New("transcript chunk source/session does not match sealing binding")
		}
		if chunk.FirstRecordSeq != chunk.Records[0].RecordSeq || chunk.LastRecordSeq != chunk.Records[len(chunk.Records)-1].RecordSeq {
			return nil, errors.New("transcript chunk sequence range does not match its records")
		}
		verifiedPlaintext := make([]byte, 0, len(chunk.Plaintext))
		for recordIndex, record := range chunk.Records {
			if recordInputBound(record) > MaxRecordInputBytes {
				return nil, errors.New("transcript record exceeds configured pre-marshal bound")
			}
			if record.RecordSeq == 0 || (recordIndex > 0 && record.RecordSeq <= chunk.Records[recordIndex-1].RecordSeq) {
				return nil, errors.New("transcript chunk records are not in strictly increasing sequence order")
			}
			trace, err := recordTrace(record)
			if err != nil || record.SourceID != binding.SourceID || trace.TraceSessionID != binding.TraceSessionID || trace.AgentRunID != chunk.AgentRunID {
				return nil, errors.New("transcript record source/session/run does not match sealing binding")
			}
			line, err := json.Marshal(record)
			if err != nil {
				return nil, fmt.Errorf("encode transcript record for binding validation: %w", err)
			}
			verifiedPlaintext = append(verifiedPlaintext, line...)
			verifiedPlaintext = append(verifiedPlaintext, '\n')
		}
		if !bytes.Equal(verifiedPlaintext, chunk.Plaintext) {
			return nil, errors.New("transcript chunk plaintext does not match its validated records")
		}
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
