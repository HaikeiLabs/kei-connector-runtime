# kei-seal/v1 foundation

This standalone Go module defines the public `kei-seal/v1` envelope/header and
canonical chunk binding from ADR-055 and the transcript-export engineering
specification (Appendix A.4). It validates strict binary framing, canonical
JSON, version/suite, required signature metadata, ML-DSA-65 signature length,
recipient wrap encoding, unique key IDs, and binding fields. Transcript
recipient selection is injected through `RecipientPolicy`; empty, duplicate,
legacy, or mixed recipient sets fail closed.

This is a parsing/validation foundation, not a sealer. `Parse` does not verify
the ML-DSA signature or authenticate/decrypt the AES-GCM body. It does not
capture transcripts, upload objects, register keys, or implement the `audit_args`
recipient path. No plaintext or alternative algorithm fallback exists.

## Cryptographic API check

Validated with the repository toolchain, Go 1.27.0 (`darwin/arm64`):

- `crypto/hpke.MLKEM768P256()` returns the hybrid KEM; `crypto/hpke.HKDFSHA256()`
  and `crypto/hpke.AES256GCM()` provide the requested KDF/AEAD. `NewSender` and
  `NewRecipient` expose the HPKE sender/recipient contexts. Its package docs
  describe MLKEM768-P256 as the `draft-ietf-hpke-pq` KEM.
- `crypto/mldsa.MLDSA65()`, `GenerateKey`, `NewPublicKey`, and `Verify` expose
  ML-DSA-65; `mldsa.Options{Context: "kei-seal/v1 chunk"}` exposes the spec's
  signature context. The Go docs state ML-DSA is unavailable with FIPS 140-3 module
  v1.0.0; it is available with module v1.26.0 or later.
- `crypto/mlkem` exposes ML-KEM-768 key types and operations.

This slice does not call crypto APIs. Before implementing sealing/opening,
confirm the Go HPKE draft KEM's exact wire/interoperability contract is the
suite intended by ADR-055, and pin FIPS module version >= v1.26.0 for any FIPS
build. Do not replace it with another KEM or signature scheme. This is a
follow-up verification boundary, not a reason to accept a non-v1 envelope.

Canonical binding JSON is deliberately constrained to ASCII identifiers,
ASCII digest text, booleans, and uint64 values. In that domain the explicit
lexicographic struct field order and `encoding/json` encoding match the RFC
8785 representation. Extending the binding types requires revisiting JCS
canonicalization rather than assuming generic JSON marshaling is sufficient.
