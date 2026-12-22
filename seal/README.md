# kei-seal/v1

This standalone Go module implements the transcript envelope and operations from ADR-055 and transcript-export spec §3.3 / appendix A.4. It validates canonical framing and binding, compresses JSON Lines with zstd level 3 (content size, checksum, no dictionary), seals with AES-256-GCM, wraps fresh 32-byte DEKs with the Go standard-library HPKE MLKEM768P256/HKDF-SHA256/AES-256-GCM suite, signs the binding/nonce/body digest with ML-DSA-65, verifies and opens strictly, and adds recipient wraps without changing body bytes or the signature.

## API

- `GenerateRecipientKey` creates hybrid HPKE key material. The private serialized key remains with the caller.
- `EncodeRecipientPublicKey` / `ParseRecipientPublicKey` encode and parse the serialized hybrid public key as lowercase extended Bech32m with HRP `keiseal`, 8-to-5 conversion with padding, and the six-symbol Bech32m checksum. The standard 90-character limit does not apply. Decode rejects uppercase/mixed case, invalid checksum or charset, wrong HRP, non-canonical padding, and wrong key size.
- `Seal(plaintext, binding, recipients, signerKeyID, signer)` returns a complete `Envelope`.
- `Verify(envelope, signerPublicKey)` checks the ML-DSA-65 signature.
- `Open(envelope, recipientKeyID, recipientPrivateKey, signerPublicKey)` verifies before unwrap/decrypt/decompress and rejects plaintext over the 4 MiB chunk limit.
- `Rewrap(envelope, sourceRecipientID, sourcePrivateKey, newRecipient, signerPublicKey)` verifies the signature and adds a wrap. It does not alter the body or signature.

Callers supply parsed recipient public keys and signing keys; transcript recipient policy validates the complete Bech32m key before accepting it. Key registration, lifecycle, storage, upload, ingest, and CLI behavior are out of scope. Signature verification is mandatory for `Open` and `Rewrap`.

## Cryptographic contract

Binding bytes are the validated canonical JSON. AES-GCM uses those bytes as AAD. Each wrap uses HPKE `info` exactly `kei-seal/v1|<key_id>|<lowercase hex SHA-256(binding)>`. The signed message is `SHA-256(binding || nonce || SHA-256(body ciphertext))`, signed with ML-DSA-65 context `kei-seal/v1 chunk`. Wraps are intentionally outside the signed message so recipient re-wrap does not require re-signing.

The only non-standard dependency is pinned `github.com/klauspost/compress v1.18.4`, used only for zstd. All cryptographic imports are Go standard-library packages. ML-DSA availability in FIPS mode requires Go's FIPS module v1.26.0 or later.

Tests cover canonical binding, envelope framing, stdlib HPKE and AES-GCM interoperability, independent zstd decode, deterministic ML-DSA/signature-message known answers, multi-recipient open, re-wrap invariance, and body/nonce/binding/signature/wrap tampering. HPKE encapsulation uses fresh randomness, so each operation is not byte-deterministic; interoperability is checked by separately invoking the stdlib HPKE receiver against the emitted wire fields.
