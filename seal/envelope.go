// Package seal defines and validates the kei-seal/v1 transcript envelope.
//
// It intentionally does not capture, upload, register keys, or provide a
// fallback cryptographic suite. Parsing a header is not cryptographic
// verification; callers must still verify the signature and authenticate the
// body before trusting an envelope.
package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

const (
	Magic      = "KSEAL1\n"
	Version    = 1
	Suite      = "HPKE-MLKEM768P256-HKDFSHA256-AES256GCM"
	MaxHeader  = 64 << 10
	NonceBytes = 12
	TagBytes   = 16
)

var (
	ErrInvalidEnvelope = errors.New("invalid kei-seal envelope")
	identifierRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$`)
	digestRE           = regexp.MustCompile(`^hmac-sha256:[A-Za-z0-9][A-Za-z0-9._:-]{0,255}:[0-9a-f]{64}$`)
)

// Binding is the canonical chunk identity authenticated as AES-GCM AAD.
// Field order is the RFC 8785 lexicographic property order. IDs are restricted
// to ASCII to keep encoding/json's string representation identical to JCS.
type Binding struct {
	AgentRunID     string `json:"agent_run_id"`
	ChunkSeq       uint64 `json:"chunk_seq"`
	ContentDigest  string `json:"content_digest"`
	FirstRecordSeq uint64 `json:"first_record_seq"`
	InstallationID string `json:"installation_id"`
	LastRecordSeq  uint64 `json:"last_record_seq"`
	OrgID          string `json:"org_id"`
	SourceID       string `json:"source_id"`
	Tail           bool   `json:"tail"`
	TraceSessionID string `json:"trace_session_id"`
	WorkspaceID    string `json:"workspace_id"`
}

// Canonical returns RFC 8785-compatible bytes for the constrained Binding
// value. All strings are ASCII identifiers/digests and all numbers are uint64.
func (b Binding) Canonical() ([]byte, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(b)
}

// Validate rejects incomplete identities and invalid record ranges.
func (b Binding) Validate() error {
	for name, value := range map[string]string{
		"agent_run_id": b.AgentRunID, "installation_id": b.InstallationID,
		"org_id": b.OrgID, "source_id": b.SourceID,
		"trace_session_id": b.TraceSessionID, "workspace_id": b.WorkspaceID,
	} {
		if !identifierRE.MatchString(value) {
			return fmt.Errorf("%w: invalid binding %s", ErrInvalidEnvelope, name)
		}
	}
	if !digestRE.MatchString(b.ContentDigest) {
		return fmt.Errorf("%w: invalid binding content_digest", ErrInvalidEnvelope)
	}
	if b.LastRecordSeq < b.FirstRecordSeq {
		return fmt.Errorf("%w: invalid record range", ErrInvalidEnvelope)
	}
	return nil
}

// Wrap is one recipient's HPKE-wrapped chunk key.
type Wrap struct {
	CT    string `json:"ct"`
	Enc   string `json:"enc"`
	KeyID string `json:"key_id"`
}

// Signature is the reserved ML-DSA-65 signature representation. This package
// validates its encoding; cryptographic verification is a separate operation.
type Signature struct {
	Alg   string `json:"alg"`
	KeyID string `json:"key_id"`
	Value string `json:"value"`
}

// Header is the versioned public metadata in a kei-seal/v1 object.
type Header struct {
	Binding Binding   `json:"binding"`
	Nonce   string    `json:"nonce"`
	Sig     Signature `json:"sig"`
	Suite   string    `json:"suite"`
	V       int       `json:"v"`
	Wraps   []Wrap    `json:"wraps"`
}

// Canonical returns the RFC 8785-compatible canonical JSON header.
func (h Header) Canonical() ([]byte, error) {
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(h)
}

// Validate enforces the complete v1 header representation and encodings.
func (h Header) Validate() error {
	if h.V != Version || h.Suite != Suite {
		return fmt.Errorf("%w: unsupported version or suite", ErrInvalidEnvelope)
	}
	if err := h.Binding.Validate(); err != nil {
		return err
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(h.Nonce)
	if err != nil || len(nonce) != NonceBytes {
		return fmt.Errorf("%w: nonce must be base64 of 12 bytes", ErrInvalidEnvelope)
	}
	if h.Sig.Alg != "ML-DSA-65" || !identifierRE.MatchString(h.Sig.KeyID) {
		return fmt.Errorf("%w: invalid signature metadata", ErrInvalidEnvelope)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(h.Sig.Value)
	if err != nil || len(sig) != 3309 {
		return fmt.Errorf("%w: signature must be base64 of 3309 bytes", ErrInvalidEnvelope)
	}
	if len(h.Wraps) == 0 {
		return fmt.Errorf("%w: at least one recipient wrap is required", ErrInvalidEnvelope)
	}
	seen := make(map[string]struct{}, len(h.Wraps))
	for _, wrap := range h.Wraps {
		if !identifierRE.MatchString(wrap.KeyID) {
			return fmt.Errorf("%w: invalid wrap key_id", ErrInvalidEnvelope)
		}
		if _, ok := seen[wrap.KeyID]; ok {
			return fmt.Errorf("%w: duplicate wrap key_id", ErrInvalidEnvelope)
		}
		seen[wrap.KeyID] = struct{}{}
		enc, encErr := base64.StdEncoding.Strict().DecodeString(wrap.Enc)
		ct, ctErr := base64.StdEncoding.Strict().DecodeString(wrap.CT)
		if encErr != nil || len(enc) != 1153 || ctErr != nil || len(ct) != 48 {
			return fmt.Errorf("%w: invalid ML-KEM-768/P-256 wrap encoding", ErrInvalidEnvelope)
		}
	}
	return nil
}

// Envelope is the binary KSEAL1 object. Body is ciphertext including the GCM
// tag. Parse validates framing and header canonicality, not signature or GCM.
type Envelope struct {
	Header Header
	Body   []byte
}

// Parse reads one complete envelope and rejects trailing or truncated bytes.
func Parse(encoded []byte) (Envelope, error) {
	var out Envelope
	if len(encoded) < len(Magic)+4 || string(encoded[:len(Magic)]) != Magic {
		return out, fmt.Errorf("%w: magic or truncated framing", ErrInvalidEnvelope)
	}
	headerLen := binary.BigEndian.Uint32(encoded[len(Magic) : len(Magic)+4])
	if headerLen == 0 || headerLen > MaxHeader {
		return out, fmt.Errorf("%w: header length out of bounds", ErrInvalidEnvelope)
	}
	headerEnd := len(Magic) + 4 + int(headerLen)
	if headerEnd > len(encoded) || len(encoded)-headerEnd < TagBytes {
		return out, fmt.Errorf("%w: truncated header or body", ErrInvalidEnvelope)
	}
	headerBytes := encoded[len(Magic)+4 : headerEnd]
	if err := decodeStrict(headerBytes, &out.Header); err != nil {
		return out, fmt.Errorf("%w: header JSON: %v", ErrInvalidEnvelope, err)
	}
	canonical, err := out.Header.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	if !bytes.Equal(canonical, headerBytes) {
		return Envelope{}, fmt.Errorf("%w: header is not canonical JSON", ErrInvalidEnvelope)
	}
	out.Body = append([]byte(nil), encoded[headerEnd:]...)
	return out, nil
}

// Marshal encodes a validated envelope using the v1 binary layout.
func (e Envelope) Marshal() ([]byte, error) {
	if len(e.Body) < TagBytes {
		return nil, fmt.Errorf("%w: ciphertext is shorter than GCM tag", ErrInvalidEnvelope)
	}
	header, err := e.Header.Canonical()
	if err != nil {
		return nil, err
	}
	if len(header) > MaxHeader {
		return nil, fmt.Errorf("%w: header length out of bounds", ErrInvalidEnvelope)
	}
	result := make([]byte, len(Magic)+4+len(header)+len(e.Body))
	copy(result, Magic)
	binary.BigEndian.PutUint32(result[len(Magic):len(Magic)+4], uint32(len(header)))
	copy(result[len(Magic)+4:], header)
	copy(result[len(Magic)+4+len(header):], e.Body)
	return result, nil
}

func decodeStrict(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("trailing JSON value")
	}
	return nil
}

// Recipient is a catalog-provided public-key descriptor. Key material is
// deliberately opaque here; key registration and parsing belong elsewhere.
type Recipient struct {
	KeyID string
	Key   string
}

// RecipientPolicy resolves recipients for a purpose. Implementations must
// return transcript keys only; a caller must not fall back to audit_args keys.
type RecipientPolicy interface {
	Recipients(purpose string) ([]Recipient, error)
}

// TranscriptRecipients validates the fail-closed recipient-policy boundary.
// Every configured recipient must have an ID and the kei-seal hybrid public
// key prefix; an empty or mixed/legacy set is an error, never plaintext mode.
func TranscriptRecipients(policy RecipientPolicy) ([]Recipient, error) {
	if policy == nil {
		return nil, errors.New("transcript recipient policy is required")
	}
	recipients, err := policy.Recipients("transcript")
	if err != nil {
		return nil, err
	}
	if len(recipients) == 0 {
		return nil, errors.New("no transcript recipient keys configured")
	}
	seen := make(map[string]struct{}, len(recipients))
	for _, recipient := range recipients {
		if !identifierRE.MatchString(recipient.KeyID) || !strings.HasPrefix(recipient.Key, "keiseal1") {
			return nil, errors.New("transcript recipient is not a kei-seal/v1 hybrid key")
		}
		if _, ok := seen[recipient.KeyID]; ok {
			return nil, errors.New("duplicate transcript recipient key ID")
		}
		seen[recipient.KeyID] = struct{}{}
	}
	return append([]Recipient(nil), recipients...), nil
}
