### Added: send the audit queue before a container goes away

`kei-proxy collector --drain` sends every audit queue and prints how many records
are left and why. It exits `0` if everything is sent, `1` if this run left
records or cannot tell, and `3` if only records set aside earlier remain. It
works while `serve` runs and after it stopped, and gives up after
`--drain-timeout` (20 seconds by default).

`KEI_AUDIT_FINAL_FLUSH_TIMEOUT` sets how long `serve` and `runtime heartbeat` try
to send the queue when they are stopped. The default stays 5 seconds, the
maximum is 5 minutes. See "Before a machine or container goes away" in
`docs/architecture.md`.

### Changed: the last send at shutdown tries again

If the control plane refused the last send, `serve` and `runtime heartbeat` gave
up at once. They now try again until the limit, so stopping can take up to 5
seconds when the control plane is not available.

### Fixed: a held queue lock no longer keeps kei-proxy from stopping

If another process held the audit queue's lock, `serve` could wait for it forever
when it was stopped. It now stops within its limit, and the records stay in the
queue.

### Fixed: the first audit records after a start keep their trace

`serve` could send records that waited in the queue before it knew that the
control plane takes trace references. Those records arrived without a trace.
