# Local process-spawn prototype

`kei-proxy spawn -- <command> [args...]` is a local process wrapper for child
launches. It is distinct from `kei-proxy run`: `spawn` does not resolve
connector credentials, authorize a command, or write run/audit records. It does
not change `run`, authorization, policy, or customer OTLP behavior.

## Correlation contract

The daemon's `PiRunSpanExporter` is authoritative. On each accepted Pi run
lifecycle start, it creates and retains a random trace ID and span ID with that
active run/session pair. The spawn client may present the run keys
`KEI_PROXY_TRACE_SESSION_ID` and `KEI_PROXY_AGENT_RUN_ID` to the owner-only,
runtime-token-authenticated `POST /v1/process-spawn:mint` route. The daemon
looks up the active pair and mints an opaque 256-bit handle; callers cannot
provide or assert a span ID.

The handle is bound to the active pair and the local `X-Kei-Session`, expires
after 15 seconds, and is consumed atomically. `spawn` passes a newly minted
one-use handle to its child in `KEI_PROXY_PROCESS_SPAWN_HANDLE`; root run-key
variables and any prior handle are removed from the child environment. A nested
spawn consumes that handle and receives a fresh one for the next child.
Siblings receive separate handles. An absent, invalid, expired, replayed, mismatched,
or stripped handle only removes correlation: the child still runs with no
spawn handle. The handle is not an identity or permission and is not used by
authorization, credential resolution, policy, or audit.

This prototype is local-only. It records no process arguments, output, working
directory, or error text, and it makes no telemetry calls from `spawn`. The
current active run lookup is based on explicit Pi lifecycle starts; after the
lifecycle end event, that pair cannot mint a child context. The runtime's
existing first-party exporter behavior is otherwise unchanged.
