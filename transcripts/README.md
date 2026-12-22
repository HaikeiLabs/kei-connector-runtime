# transcripts

This directory is the public standalone Go module
`github.com/HaikeiLabs/kei-connector-runtime/transcripts`. It has no external
dependencies and can be imported by runtime consumers independently of the
runtime root module.

`RecordSchema` identifies the JSON envelope as `kei.transcript-record/v1`.
`NewRecord` creates the envelope and `MarshalRecord` serializes it. Callers
must redact transcript bytes first with `RedactTranscript`; envelope creation
does not silently change content.

The redactor preserves the current `kei-cli` feedback-export rules. Routine
credential matches are replaced with `[REDACTED:<rule>]` and counted. `kh_live`
and `KEI_RUNTIME_TOKEN` matches are also removed, but set
`RedactionResult.RuntimeTokenLeak` and are not included in the routine counts.

This module does not locate harness files or upload/store transcript records.
The follow-up CLI migration must replace its private redaction implementation
with this package, then separately move its existing Claude, Codex, and
OpenCode locator implementations and tests out of `kei-cli/internal/app` into
a public runtime locator API, updating the CLI imports and preserving the
current path-selection behavior. This slice defines no locator API or harness
file paths; the CLI retains its current locators unchanged.
