### Fixed: trace IDs on Claude Code records and on heartbeat-only installs

`kei-proxy runtime heartbeat` now stamps `trace`, `session_ref` and the
outcome fields on the audit records it ships, as `kei-proxy serve` does, and
keeps the trace session map in `sessions.json` in its own state directory.
Before, harness hook records shipped by the heartbeat service had none of
these. Both commands also ask the catalog for its contract features on each
heartbeat; before, the first heartbeat cleared them and turned stamping off.
