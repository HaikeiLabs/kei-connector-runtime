### Changed: old state files are cleaned up

`kei-proxy serve` and `kei-proxy runtime heartbeat` now clean the runtime state
directory at start and every hour. They remove temp files that a killed process
left more than an hour ago, and sign-in notice markers older than 24 hours.
Unsent audit records, lock files and unknown files are never removed.

`claude-decisions.json` no longer keeps finished tool calls. A call is dropped
once the records that close it are in the audit queue, so the file stays small
in long Claude Code sessions. No action is needed.
