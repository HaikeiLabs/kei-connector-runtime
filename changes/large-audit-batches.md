### Fixed: large batches of audit records are sent in several requests

Harness tool and `kei-proxy run` records are now sent in requests that stay
within the control plane's limits. A record that is too large alone is sent
without its encrypted arguments.

The full record then stays on disk in `<queue>.unsent`, as does any of these
records the control plane does not accept. A warning gives the reason, the
number of records and the file's size. Nothing deletes that file automatically.
See "Records that cannot be sent" in `docs/architecture.md`.
