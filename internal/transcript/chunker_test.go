package transcript

import (
	"bytes"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

func record(seq uint64, run string, observed *string, size int) Record {
	return Record{V: 1, Trace: json.RawMessage(fmt.Sprintf(`{"trace_session_id":"session_1","agent_run_id":%q,"parent_agent_run_id":null,"linkage":"none"}`, run)), SourceID: "source_1", RecordSeq: seq, ObservedAt: observed, HarnessKind: "codex", Role: "agent", Kind: "message", Native: json.RawMessage(fmt.Sprintf(`{"text":%q}`, strings.Repeat("x", size)))}
}

func TestChunkRecordsDeterministicAndRunBounded(t *testing.T) {
	input := []Record{record(1, "run_1", nil, 10), record(2, "run_1", nil, 10), record(3, "run_2", nil, 10)}
	key := bytes.Repeat([]byte{0x42}, 32)
	first, err := ChunkRecords(input, key, "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	second, err := ChunkRecords(input, key, "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != 2 || len(first[0].Records) != 2 || first[0].Tail || first[1].Records[0].RecordSeq != 3 || !first[1].Tail {
		t.Fatalf("chunks = %#v", first)
	}
	for i := range first {
		if first[i].ContentDigest != second[i].ContentDigest || !bytes.Equal(first[i].Plaintext, second[i].Plaintext) {
			t.Fatal("chunking is not deterministic")
		}
	}
}

func TestChunkRecordsEnforcesRecordAndByteBoundaries(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	many := make([]Record, MaxChunkRecords+1)
	for i := range many {
		many[i] = record(uint64(i+1), "run_1", nil, 1)
	}
	chunks, err := ChunkRecords(many, key, "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 2 || len(chunks[0].Records) != MaxChunkRecords || chunks[0].Tail || !chunks[1].Tail {
		t.Fatalf("record-limit chunks: %d / %d, tail=%v/%v", len(chunks), len(chunks[0].Records), chunks[0].Tail, chunks[1].Tail)
	}

	large := []Record{record(1, "run_1", nil, 1_100_000), record(2, "run_1", nil, 1_100_000), record(3, "run_1", nil, 1_100_000), record(4, "run_1", nil, 1_100_000)}
	chunks, err = ChunkRecords(large, key, "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 2 || len(chunks[0].Records) != 3 || len(chunks[0].Plaintext) > MaxChunkBytes {
		t.Fatalf("byte-limit chunks = %d", len(chunks))
	}
}

func TestChunkRecordsUsesHMACAndNativeNullTimestamp(t *testing.T) {
	input := []Record{record(1, "run_1", nil, 3)}
	chunks, err := ChunkRecords(input, bytes.Repeat([]byte{0x42}, 32), "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	wantLine, _ := json.Marshal(input[0])
	want := append(wantLine, '\n')
	if !bytes.Equal(chunks[0].Plaintext, want) || !bytes.Contains(want, []byte(`"observed_at":null`)) {
		t.Fatalf("plaintext = %s", want)
	}
	key := bytes.Repeat([]byte{0x42}, 32)
	digest, err := ContentDigest(key, "dk_1", want)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(want)
	if digest != "hmac-sha256:dk_1:"+hex.EncodeToString(mac.Sum(nil)) {
		t.Fatalf("digest = %q", digest)
	}
}

func TestSealerNoRecipientsProducesNoOutputAndSigns(t *testing.T) {
	private, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	public, _, err := seal.GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := seal.ParseRecipientPublicKey("recipient_1", mustEncodeRecipient(t, public))
	if err != nil {
		t.Fatal(err)
	}
	chunks, err := ChunkRecords([]Record{record(1, "run_1", nil, 1)}, bytes.Repeat([]byte{0x42}, 32), "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	binding := seal.Binding{AgentRunID: "run_1", ChunkSeq: 0, ContentDigest: chunks[0].ContentDigest, FirstRecordSeq: 1, LastRecordSeq: 1, InstallationID: "install_1", OrgID: "org_1", SourceID: "source_1", TraceSessionID: "session_1", WorkspaceID: "workspace_1", Tail: true}
	sealer := Sealer{PipelineVersion: PipelineVersion, SignerKeyID: "signer_1", Signer: private, DigestKeyID: "dk_1", DigestKey: bytes.Repeat([]byte{0x42}, 32)}
	out, err := sealer.Seal(chunks, binding, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 0 {
		t.Fatal("empty recipients emitted output")
	}
	out, err = sealer.Seal(chunks, binding, []seal.RecipientPublicKey{parsed})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0].PipelineVersion != PipelineVersion {
		t.Fatalf("sealed chunks = %#v", out)
	}
	if err := seal.Verify(out[0].Envelope, private.PublicKey()); err != nil {
		t.Fatalf("signature did not verify: %v", err)
	}
}

func mustEncodeRecipient(t *testing.T, key []byte) string {
	t.Helper()
	encoded, err := seal.EncodeRecipientPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}
