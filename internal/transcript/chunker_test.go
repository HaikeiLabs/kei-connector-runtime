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
	exact := make([]Record, MaxChunkRecords)
	for i := range exact {
		exact[i] = record(uint64(i+1), "run_1", nil, 1)
	}
	exactChunks, err := ChunkRecords(exact, key, "dk_1")
	if err != nil || len(exactChunks) != 1 || exactChunks[0].Tail {
		t.Fatalf("exact record limit should be a sealed non-tail chunk: chunks=%d err=%v", len(exactChunks), err)
	}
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

	large := make([]Record, 8)
	for i := range large {
		large[i] = record(uint64(i+1), "run_1", nil, 500_000)
	}
	chunks, err = ChunkRecords(large, key, "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if len(chunks) != 1 || len(chunks[0].Records) != 8 || len(chunks[0].Plaintext) > MaxChunkBytes {
		t.Fatalf("byte-bound chunks = %d / %d", len(chunks), len(chunks[0].Records))
	}
}

func TestChunkRecordsRejectsDuplicateTraceIdentityKeys(t *testing.T) {
	for _, tc := range []struct {
		name, duplicateKey, field string
	}{
		{"exact session key", "trace_session_id", "trace_session_id"},
		{"case-folded session key", "Trace_Session_Id", "trace_session_id"},
		{"exact run key", "agent_run_id", "agent_run_id"},
		{"case-folded run key", "Agent_Run_Id", "agent_run_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := record(1, "run_1", nil, 1)
			r.Trace = json.RawMessage(fmt.Sprintf(`{"trace_session_id":"session_1","agent_run_id":"run_1",%q:"other"}`, tc.duplicateKey))
			if _, err := ChunkRecords([]Record{r}, bytes.Repeat([]byte{0x42}, 32), "dk_1"); err == nil || !strings.Contains(err.Error(), "duplicate "+tc.field) {
				t.Fatalf("duplicate %s err = %v", tc.field, err)
			}
		})
	}
}

func TestChunkRecordsEnforcesBatchRecordCountBound(t *testing.T) {
	records := make([]Record, MaxBatchRecords+1)
	for i := range records {
		records[i] = record(uint64(i+1), "run_1", nil, 1)
	}
	if _, err := ChunkRecords(records, bytes.Repeat([]byte{0x42}, 32), "dk_1"); err == nil || !strings.Contains(err.Error(), "record bound") {
		t.Fatalf("over-count batch err = %v", err)
	}
}

func TestChunkRecordsRejectsBeforeMarshalingOversizedInput(t *testing.T) {
	r := record(1, "run_1", nil, 1)
	// Even though Native is valid JSON and under MaxRecordBytes, the conservative
	// pre-marshal estimate rejects it before json.Marshal or the redactor runs.
	r.Native = json.RawMessage(`{"text":"` + strings.Repeat("x", MaxRecordInputBytes) + `"}`)
	if _, err := ChunkRecords([]Record{r}, bytes.Repeat([]byte{0x42}, 32), "dk_1"); err == nil || !strings.Contains(err.Error(), "pre-marshal bound") {
		t.Fatalf("oversized input err = %v", err)
	}
}

func TestChunkRecordsPreMarshalBoundIncludesRawMessageEscaping(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		repetitions int
	}{
		{"HTML characters", "<>&", MaxRecordInputBytes / 6},
		{"U+2028 and U+2029", "\u2028\u2029", MaxRecordInputBytes / 12},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := record(1, "run_1", nil, 1)
			// These characters expand under json.Marshal although the raw input
			// remains below the conservative encoded budget.
			r.Native = json.RawMessage(`{"text":"` + strings.Repeat(tc.value, tc.repetitions) + `"}`)
			if len(r.Native) >= MaxRecordInputBytes {
				t.Fatal("test input must remain under the pre-marshal budget before escaping")
			}
			if _, err := ChunkRecords([]Record{r}, bytes.Repeat([]byte{0x42}, 32), "dk_1"); err == nil || !strings.Contains(err.Error(), "pre-marshal bound") {
				t.Fatalf("escaped oversized input err = %v", err)
			}
		})
	}
}

func TestChunkRecordsRedactsBeforeChunking(t *testing.T) {
	input := []Record{record(1, "run_1", nil, 1)}
	input[0].Native = json.RawMessage(`{"text":"token: supersecretvalue"}`)
	chunks, err := ChunkRecords(input, bytes.Repeat([]byte{0x42}, 32), "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(chunks[0].Plaintext, []byte("supersecretvalue")) || !bytes.Contains(chunks[0].Plaintext, []byte("[REDACTED:generic_secret]")) {
		t.Fatalf("chunk plaintext was not redacted: %s", chunks[0].Plaintext)
	}
}

func TestChunkRecordsClosesAtSourceAndSessionChangesAndBoundsBatch(t *testing.T) {
	key := bytes.Repeat([]byte{0x42}, 32)
	for _, change := range []struct {
		name string
		edit func(*Record)
	}{
		{"source", func(r *Record) { r.SourceID = "source_2" }},
		{"session", func(r *Record) { r.Trace = json.RawMessage(`{"trace_session_id":"session_2","agent_run_id":"run_1"}`) }},
	} {
		first, second := record(1, "run_1", nil, 1), record(2, "run_1", nil, 1)
		change.edit(&second)
		chunks, err := ChunkRecords([]Record{first, second}, key, "dk_1")
		if err != nil || len(chunks) != 2 || chunks[0].Tail || !chunks[1].Tail {
			t.Fatalf("%s change did not close chunk: chunks=%#v err=%v", change.name, chunks, err)
		}
	}

	tooLarge := make([]Record, 9)
	for i := range tooLarge {
		tooLarge[i] = record(uint64(i+1), "run_1", nil, 500_000)
	}
	if _, err := ChunkRecords(tooLarge, key, "dk_1"); err == nil || !strings.Contains(err.Error(), "batch exceeds") {
		t.Fatalf("over-budget batch err = %v", err)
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

	mismatched := append([]Chunk(nil), chunks...)
	mismatched[0].Records = append([]Record(nil), chunks[0].Records...)
	mismatched[0].Records[0].SourceID = "other_source"
	if _, err := sealer.Seal(mismatched, binding, []seal.RecipientPublicKey{parsed}); err == nil {
		t.Fatal("sealer accepted a record whose source does not match the binding")
	}
	mismatched[0].Records[0] = chunks[0].Records[0]
	mismatched[0].Records[0].Trace = json.RawMessage(`{"trace_session_id":"other_session","agent_run_id":"run_1"}`)
	if _, err := sealer.Seal(mismatched, binding, []seal.RecipientPublicKey{parsed}); err == nil {
		t.Fatal("sealer accepted a record whose trace session does not match the binding")
	}
	mismatched[0] = chunks[0]
	mismatched[0].Plaintext = []byte(`{"source_id":"other_source"}`)
	if _, err := sealer.Seal(mismatched, binding, []seal.RecipientPublicKey{parsed}); err == nil {
		t.Fatal("sealer accepted plaintext that differs from the validated records")
	}
	mismatched[0] = chunks[0]
	mismatched[0].FirstRecordSeq = 2
	if _, err := sealer.Seal(mismatched, binding, []seal.RecipientPublicKey{parsed}); err == nil || !strings.Contains(err.Error(), "sequence range") {
		t.Fatalf("sealer accepted mismatched first sequence: %v", err)
	}
	mismatched[0] = chunks[0]
	mismatched[0].LastRecordSeq = 2
	if _, err := sealer.Seal(mismatched, binding, []seal.RecipientPublicKey{parsed}); err == nil || !strings.Contains(err.Error(), "sequence range") {
		t.Fatalf("sealer accepted mismatched last sequence: %v", err)
	}
	ordered, err := ChunkRecords([]Record{record(2, "run_1", nil, 1), record(1, "run_1", nil, 1)}, bytes.Repeat([]byte{0x42}, 32), "dk_1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sealer.Seal(ordered, binding, []seal.RecipientPublicKey{parsed}); err == nil || !strings.Contains(err.Error(), "increasing sequence") {
		t.Fatalf("sealer accepted out-of-order records: %v", err)
	}
	acrossChunks, err := ChunkRecords([]Record{record(2, "run_1", nil, 1), record(1, "run_2", nil, 1)}, bytes.Repeat([]byte{0x42}, 32), "dk_1")
	if err != nil || len(acrossChunks) != 2 {
		t.Fatalf("cross-chunk test setup: chunks=%d err=%v", len(acrossChunks), err)
	}
	if _, err := sealer.Seal(acrossChunks, binding, []seal.RecipientPublicKey{parsed}); err == nil || !strings.Contains(err.Error(), "increasing sequence order for source") {
		t.Fatalf("sealer accepted out-of-order sequences across chunks: %v", err)
	}
}

func TestSealerRejectsAggregateBatchLimitsBeforeSigning(t *testing.T) {
	sealer := Sealer{PipelineVersion: PipelineVersion}
	binding := seal.Binding{SourceID: "source_1", TraceSessionID: "session_1"}
	chunks := make([]Chunk, 8)
	for i := range chunks {
		first := uint64(i*MaxChunkRecords + 1)
		records := make([]Record, MaxChunkRecords)
		for j := range records {
			records[j] = record(first+uint64(j), "run_1", nil, 1)
		}
		chunks[i] = Chunk{
			Records: records, Plaintext: []byte{0},
			SourceID: "source_1", TraceSessionID: "session_1",
			FirstRecordSeq: first, LastRecordSeq: first + MaxChunkRecords - 1,
		}
	}
	if _, err := sealer.Seal(chunks, binding, []seal.RecipientPublicKey{{}}); err == nil || !strings.Contains(err.Error(), "record bound") {
		t.Fatalf("sealer accepted aggregate record overflow: %v", err)
	}

	chunks = []Chunk{
		{Records: []Record{record(1, "run_1", nil, 1)}, Plaintext: make([]byte, MaxChunkBytes), SourceID: "source_1", TraceSessionID: "session_1", FirstRecordSeq: 1, LastRecordSeq: 1},
		{Records: []Record{record(2, "run_2", nil, 1)}, Plaintext: make([]byte, MaxChunkBytes), SourceID: "source_1", TraceSessionID: "session_1", FirstRecordSeq: 2, LastRecordSeq: 2},
	}
	if _, err := sealer.Seal(chunks, binding, []seal.RecipientPublicKey{{}}); err == nil || !strings.Contains(err.Error(), "byte plaintext budget") {
		t.Fatalf("sealer accepted aggregate plaintext overflow: %v", err)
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
