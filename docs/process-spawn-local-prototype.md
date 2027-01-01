# Local process-spawn prototype

`kei-proxy spawn -- <command> [args...]` is a local process wrapper for child
launches. It is distinct from `kei-proxy run`: `spawn` does not resolve
connector credentials, authorize a command, or write run/audit records. It does
not change `run`, authorization, policy, or customer OTLP behavior.

## Correlation contract

The daemon's `PiRunSpanExporter` is authoritative. On each accepted Pi run
lifecycle start, it creates and retains a random trace ID and span ID with that
active run/session pair. The spawn client may present the run keys
`KEI_PROXY_TRACE_SESSION_ID` and `KEI_PROXY_AGENT_RUN_ID` to the tokenless,
owner-only Unix-socket `POST /v1/process-spawn:mint` route. The spawn client
neither requires nor sends the runtime token. The daemon looks up the active
pair and mints an opaque 256-bit handle; callers cannot provide or assert a
span ID. The same local-only boundary applies to handle consume and process-span
start/end routes. These routes are not served tokenlessly over TCP.

The handle is bound to the active pair and the local `X-Kei-Session`, expires
after 15 seconds, and is consumed atomically. An absent session header selects
the default (empty-ID) session; a named header selects that session. Either
value scopes the handle but is not authentication. `spawn` passes a newly minted
one-use handle to its child in `KEI_PROXY_PROCESS_SPAWN_HANDLE`; root run-key
variables and any prior handle are removed from the child environment. A nested
spawn consumes that handle and receives a fresh one only after re-resolving
the exact parent pair and matching its runtime trace/span IDs. Siblings receive
separate handles. An absent, invalid, expired, replayed, mismatched, inactive,
or stripped handle only removes correlation: the child still runs with no
spawn handle. Consumption burns a handle before active-parent validation, so a
failed renewal cannot be retried. The handle is not an identity or permission
and is not used by authorization, credential resolution, policy, or audit.

This prototype is local-only. `spawn` sends only bounded correlation requests
over the owner-only Unix socket; only the runtime daemon exports spans. It
records no process arguments, output, working directory, or error text. The
current active run lookup is based on explicit Pi lifecycle starts; after the
lifecycle end event, that pair cannot mint a child context. The runtime's
existing first-party exporter behavior is otherwise unchanged. At an explicit
Pi lifecycle start, the runtime consumes the optional handle, checks its session
scope, and re-resolves the exact active parent trace/span. Only that validated
parent is stored on the new active run pair. The child span reuses the parent's
trace ID and sets `parentSpanId` to the exact parent span ID; its own span ID is
newly generated. Missing, invalid, expired, replayed, mismatched, inactive, or
dropped handles leave the run as an unlinked root. The handle is removed before
the event reaches the lifecycle recorder.
