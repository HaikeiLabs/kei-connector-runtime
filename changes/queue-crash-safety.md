### Fixed: the audit queue after a crash or on a full disk

- When a full queue makes room, the records it removes are counted first. After a
  crash the count can be too high, never too low.
- A segment number is never used twice, so the saved send position always belongs
  to the segment it was made for.
- A line that was cut short no longer affects the record after it. The collector
  keeps lines it cannot read in `<queue>.unsent`, with the reason `unreadable` or
  `malformed`, instead of only logging them. `collector --drain` reports them.
- Hook and credential records need their `event_class`, as lifecycle records
  already did. Every kei-proxy command sets it.
- A very large `KEI_PROXY_AUDIT_MAX_BYTES` works.

### Changed: `collector --drain` says when there is no queue

For a directory where nothing was recorded yet it prints `no queue here yet`
instead of `0 records left`. The exit code is still `0`.
