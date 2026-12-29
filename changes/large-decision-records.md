### Fixed: a decision record that is too large for a request stays on disk

A decision record over the control plane's limit of 1 MiB for a request is now
kept in `<queue>.unsent` with the reason `too_large`, as harness tool records
are. It is counted in `<queue>.state` and logged once, and the other records are
sent as before. See "Records that cannot be sent" in `docs/architecture.md`.
