### Fixed: a decision record that is too large for a request is sent without its encrypted arguments

A decision record over the control plane's limit of 1 MiB for a request is now
sent without `args_ciphertext` and `recipient_key_ids`, and the full record is
kept in `<queue>.unsent` with the reason `ciphertext_not_sent`, as for harness
tool records. If it is too large even so, it is kept with the reason `too_large`
and not sent. Either is counted in `<queue>.state` and logged. Requests with
decision records now stay within the control plane's limits of 1 MiB and 100
records. See "Records that cannot be sent" in `docs/architecture.md`.
