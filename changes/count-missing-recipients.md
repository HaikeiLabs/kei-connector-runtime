### Added: a count of audit records without encrypted arguments

When an organization has no active customer key, audit records carry only a
digest of their arguments. The collector now counts these hook and
`kei-proxy run` records in `no_recipient` in `<queue>.state` and logs the number
at info level. What is recorded and sent does not change.
