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

`NewLocator` exposes the Claude Code, Codex, and OpenCode transcript locators.
Pass a `LocatorDeps` value with the home directory, working directory, and
optional cache directory, `Getenv` callback, `FileSystem` implementation, and
OpenCode `RunCmd` callback. A nil filesystem uses the OS filesystem; a nil
command callback is an error only when locating OpenCode transcripts. The
locators preserve the CLI's current path selection: Claude's encoded project
path and latest-file selection, Codex rollout metadata and cwd matching, and
OpenCode session-list/export commands. Pi is intentionally not supported.

This package does not read or redact transcript contents on behalf of callers,
or upload/store transcript records. The CLI migration should replace its
private locator implementations and locator behavior tests with this API while
retaining CLI-specific export, redaction, and upload behavior. That migration
can translate its existing path fields and injectable callbacks to
`LocatorDeps`; no public CLI behavior or Pi path is part of this module change.
