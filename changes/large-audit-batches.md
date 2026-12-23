### Fixed: large batches of audit records are sent in several requests

Harness tool and `kei-proxy run` records are now sent in requests that stay
within the control plane's limits. Records that are malformed or too large do
not hold up the others: they stay on disk in `<queue>.unsent`. A warning gives
the reason, the number of records and the file's size, and nothing deletes the
file automatically. If the control plane refuses a whole request, the queue
waits and is retried, as before. See "Records that cannot be sent" in
`docs/architecture.md`.
