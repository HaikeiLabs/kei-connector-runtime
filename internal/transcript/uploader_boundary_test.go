package transcript

import (
	"testing"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

// This is intentionally a handoff test, not a claim that the uploader can
// inspect redaction provenance. C8b owns that property; uploader checks the
// sealed boundary and metadata before persisting opaque ciphertext.
func TestDurableBacklogAcceptsC8bSealedChunkHandoff(t *testing.T) {
	item := testUploadItem(t, 64)
	envelope, err := seal.Parse(item.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	chunk := SealedChunk{Envelope: envelope, PipelineVersion: item.Metadata.PipelineVersion, PlainBytes: item.Metadata.PlainBytes, RecordCount: item.Metadata.RecordCount, FirstRecordSeq: item.Metadata.FirstRecordSeq, LastRecordSeq: item.Metadata.LastRecordSeq}
	backlog := testBacklog(t, 1<<20)
	if err := backlog.AddSealedChunk(chunk, item.Metadata); err != nil {
		t.Fatal(err)
	}
	queued, _, err := backlog.Oldest()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateSealedUpload(queued); err != nil {
		t.Fatalf("queued C8b output failed validation: %v", err)
	}
}
