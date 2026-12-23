package seal

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func vectorHeader() Header {
	return Header{
		V: Version, Suite: Suite,
		Binding: Binding{
			AgentRunID: "run_01", ChunkSeq: 3,
			ContentDigest:  "hmac-sha256:dk_01:" + strings.Repeat("a", 64),
			FirstRecordSeq: 6000, InstallationID: "inst_01", LastRecordSeq: 7999,
			OrgID: "org_01", SourceID: "src_01", Tail: false,
			TraceSessionID: "session_01", WorkspaceID: "ws_01",
		},
		Nonce: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, NonceBytes)),
		Wraps: []Wrap{{
			KeyID: "recipient_01",
			Enc:   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, 1153)),
			CT:    base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, 48)),
		}},
		Sig: Signature{
			KeyID: "signer_01", Alg: "ML-DSA-65",
			Value: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x44}, 3309)),
		},
	}
}

func TestCanonicalBindingVector(t *testing.T) {
	b := vectorHeader().Binding
	got, err := b.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"agent_run_id":"run_01","chunk_seq":3,"content_digest":"hmac-sha256:dk_01:` + strings.Repeat("a", 64) + `","first_record_seq":6000,"installation_id":"inst_01","last_record_seq":7999,"org_id":"org_01","source_id":"src_01","tail":false,"trace_session_id":"session_01","workspace_id":"ws_01"}`
	if string(got) != want {
		t.Fatalf("canonical binding mismatch\n got: %s\nwant: %s", got, want)
	}
	vector, err := os.ReadFile(filepath.Join("testdata", "binding-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, bytes.TrimSuffix(vector, []byte("\n"))) {
		t.Fatal("canonical binding differs from golden vector")
	}
}

func TestEnvelopeRoundTripAndGoldenHeader(t *testing.T) {
	e := Envelope{Header: vectorHeader(), Body: bytes.Repeat([]byte{0x55}, TagBytes+3)}
	encoded, err := e.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(parsed.Body, e.Body) || parsed.Header.Binding != e.Header.Binding {
		t.Fatal("parsed envelope differs from input")
	}
}

func TestParseRejectsMalformedAndNonCanonicalEnvelope(t *testing.T) {
	valid, err := (Envelope{Header: vectorHeader(), Body: bytes.Repeat([]byte{1}, TagBytes)}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string][]byte{
		"magic":         append([]byte("X"), valid[1:]...),
		"truncated":     valid[:len(valid)-1],
		"trailing JSON": withHeader(valid, append(validHeader(t), []byte(` {}`)...)),
		"unknown field": withHeader(valid, []byte(`{"unknown":1}`)),
		"noncanonical":  withHeader(valid, []byte(strings.Replace(string(validHeader(t)), `"v":1`, `"v": 1`, 1))),
	}
	for name, data := range mutations {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(data); err == nil {
				t.Fatal("Parse unexpectedly accepted invalid input")
			}
		})
	}
	badLength := append([]byte(nil), valid...)
	binary.BigEndian.PutUint32(badLength[len(Magic):len(Magic)+4], MaxHeader+1)
	if _, err := Parse(badLength); err == nil {
		t.Fatal("Parse accepted oversized header")
	}
}

func TestHeaderRejectsVersionSuiteWrapAndBindingErrors(t *testing.T) {
	tests := map[string]func(*Header){
		"version":             func(h *Header) { h.V++ },
		"suite":               func(h *Header) { h.Suite = "other" },
		"empty wraps":         func(h *Header) { h.Wraps = nil },
		"bad nonce":           func(h *Header) { h.Nonce = "AA==" },
		"bad digest":          func(h *Header) { h.Binding.ContentDigest = "sha256:bad" },
		"range":               func(h *Header) { h.Binding.LastRecordSeq = 0 },
		"duplicate recipient": func(h *Header) { h.Wraps = append(h.Wraps, h.Wraps[0]) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			h := vectorHeader()
			mutate(&h)
			if err := h.Validate(); err == nil {
				t.Fatal("Validate unexpectedly succeeded")
			}
		})
	}
}

func TestTranscriptRecipientPolicyFailsClosed(t *testing.T) {
	validKey := func(id string) Recipient {
		t.Helper()
		pub, _, err := GenerateRecipientKey()
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := EncodeRecipientPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return Recipient{KeyID: id, Key: encoded}
	}
	r1, r1Duplicate := validKey("r1"), validKey("r1")
	r2 := validKey("r2")
	for _, tc := range []struct {
		name    string
		keys    []Recipient
		wantErr bool
	}{
		{name: "hybrid recipient", keys: []Recipient{r1}},
		{name: "empty", wantErr: true},
		{name: "legacy key", keys: []Recipient{{KeyID: "r1", Key: "age1legacy"}}, wantErr: true},
		{name: "malformed hybrid key", keys: []Recipient{{KeyID: "r1", Key: "keiseal1public"}}, wantErr: true},
		{name: "mixed", keys: []Recipient{r1, Recipient{KeyID: "r2", Key: "age1legacy"}}, wantErr: true},
		{name: "duplicate", keys: []Recipient{r1, r1Duplicate}, wantErr: true},
		{name: "multiple valid", keys: []Recipient{r1, r2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := staticPolicy{keys: tc.keys}
			got, err := TranscriptRecipients(policy)
			if (err != nil) != tc.wantErr {
				t.Fatalf("got recipients=%v err=%v; wantErr=%v", got, err, tc.wantErr)
			}
			if err == nil && len(got) != len(tc.keys) {
				t.Fatal("recipient set changed")
			}
		})
	}
	if _, err := TranscriptRecipients(nil); err == nil {
		t.Fatal("nil policy accepted")
	}
	if _, err := TranscriptRecipients(staticPolicy{err: errors.New("unavailable")}); err == nil {
		t.Fatal("policy error ignored")
	}
}

type staticPolicy struct {
	keys []Recipient
	err  error
}

func (p staticPolicy) Recipients(purpose string) ([]Recipient, error) {
	if purpose != "transcript" {
		return nil, errors.New("unexpected purpose")
	}
	return p.keys, p.err
}

func validHeader(t *testing.T) []byte {
	t.Helper()
	b, err := vectorHeader().Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func withHeader(envelope, header []byte) []byte {
	out := make([]byte, len(Magic)+4+len(header)+TagBytes)
	copy(out, Magic)
	binary.BigEndian.PutUint32(out[len(Magic):len(Magic)+4], uint32(len(header)))
	copy(out[len(Magic)+4:], header)
	return out
}

func TestHeaderJSONIsCanonicalBytes(t *testing.T) {
	var h Header
	if err := json.Unmarshal(validHeader(t), &h); err != nil {
		t.Fatal(err)
	}
	got, err := h.Canonical()
	if err != nil || !bytes.Equal(got, validHeader(t)) {
		t.Fatalf("canonical JSON round trip failed: %v", err)
	}
}
