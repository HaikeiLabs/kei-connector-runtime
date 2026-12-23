### Fixed: large batches of audit records are sent in several requests

Harness tool and `kei-proxy run` records are now sent in requests that stay
within the control plane's limits. Records that are not sent as they are stay on
disk in `<queue>.unsent`. A warning gives the reason, the number of records and
the file's size, and nothing deletes the file automatically. If the control
plane refuses every record, the queue waits and is retried. See "Records that
cannot be sent" in `docs/architecture.md`.
