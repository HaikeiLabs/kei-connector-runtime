### Added: send the audit queue before a container goes away

`kei-proxy collector --drain` sends every audit queue, prints how many records
are left and why, and exits `1` if any are. It works while `serve` runs and after
it stopped, and gives up after `--drain-timeout` (20 seconds by default).

`KEI_AUDIT_FINAL_FLUSH_TIMEOUT` sets how long `serve` and `runtime heartbeat` try
to send the queue when they are stopped. The default stays 5 seconds, the
maximum is 5 minutes. See "Before a machine or container goes away" in
`docs/architecture.md`.

### Fixed: a held queue lock no longer keeps kei-proxy from stopping

If another process held the audit queue's lock, `serve` could wait for it forever
when it was stopped. It now stops within its limit, and the records stay in the
queue.
