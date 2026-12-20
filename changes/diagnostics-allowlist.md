### Added: allowlist contract for first-party diagnostics

First-party diagnostics now ships only the resource and record attribute keys and event names listed in docs/contracts/diagnostics_allowlist.json. Anything else — including identity-shaped attribute keys and email-shaped values — is dropped before send; a record whose event name is not allowlisted is dropped whole and counted as `not_allowlisted` in the local telemetry status.
