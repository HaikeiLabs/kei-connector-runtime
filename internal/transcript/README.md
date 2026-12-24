# Transcript upload boundary

`ChunkRecords` performs redaction, and `Sealer.Seal` produces C8b `SealedChunk`
values. `NewUploadItemFromSealedChunk` is the supported handoff to the uploader;
`DurableBacklog.AddSealedChunk` persists that handoff. Uploader code accepts
ciphertext and metadata only and never receives plaintext transcript records.

The uploader cannot prove that the input to C8b was redacted. Redaction
provenance belongs to `ChunkRecords`/`Sealer`; this is an explicit ownership
boundary, not an uploader guarantee. At the handoff, the uploader does reject
plaintext/non-KSEAL data and verifies the envelope's trace, run, source, chunk
sequence, record range, tail flag, digest, and recipient IDs against metadata.
Catalog C6 remains responsible for credential-scope equality and signature
verification.
