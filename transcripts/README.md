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
OpenCode session-list/export commands. Pi's session file is supplied directly
from the path reported by Pi; `NewPiSource` never searches for sessions.

`NewClaudeSource`, `NewCodexSource`, and `NewOpenCodeSource` adapt a public
locator for a session already known to the caller. `NewPiSource` adapts the
reported absolute session-file path for a known Pi session. Sources return native JSON
records and source-local cursors; they do not discover sessions or write
transcript content. File cursor identity includes the file path and inode, and
same-inode rewrites are detected with a durable fingerprint of bytes before the
cursor. File JSONL records are read with a 2 MiB bound; oversized records are
represented by a deterministic truncation marker and carry `truncated_bytes`
through normalization. OpenCode JSONL exports stream records with that same
per-record bound. OpenCode's JSON-object export format is accepted only when
the complete export is at most 2 MiB; larger objects fail closed because the
current object parser cannot safely bound nested message values. OpenCode
cursors use message IDs scoped to one session.
`FileCursorStore` persists cursor metadata through
an atomic rename with owner-only permissions; losing it makes a source reread
from the beginning with its deterministic source ID.

`HarnessNormalizer` wraps each supported native record, including Pi message
entries, in the transcript v1 record contract, applies the shared redactor,
uses only native timestamps (or null), and removes model reasoning before
returning records. It does not seal,
upload, or write transcript plaintext to disk. The source and normalizer
interfaces leave those later pipeline stages to their callers.
