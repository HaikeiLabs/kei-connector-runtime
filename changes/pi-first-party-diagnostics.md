### Added: Pi first-party diagnostics relay

The first-party daemon socket now accepts Pi tool-completion outcomes only: bounded tool name and observed success, error, or unknown outcome. Pi error outcomes use a fixed execution-failed code. Eligibility, freshness, and the unconditional local opt-out remain enforced by the daemon.
