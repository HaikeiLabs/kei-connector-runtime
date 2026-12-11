# Runtime diagnostic OTLP export

`internal/diagnostics` is an opt-in diagnostic exporter primitive for runtime
lifecycle signals. It is deliberately separate from the decision-audit spool,
audit collector, and policy authorization result. It emits only completed
tool-call lifecycle records through OTLP/gRPC; it does not create or modify
audit rows. Harness hook invocations explicitly load the config and construct the exporter.
The hook caller enables this only when `KEI_DIAGNOSTICS_OTLP_ENDPOINT` is set;
no endpoint means no diagnostics setup or network connection. Other runtime
commands remain unwired. The hook path emits log-only lifecycle records and
never creates spans or trace IDs. It shuts down with a 100 ms caller deadline;
export may be dropped when that deadline or the bounded queue is exhausted.

## Enablement and destination

No endpoint means no exporter setup and no network connection. The exporter
reads only Kei-specific variables when its caller explicitly invokes
`ConfigFromEnv`; generic `OTEL_*` variables do not enable it.

```sh
KEI_DIAGNOSTICS_OTLP_ENDPOINT=http://127.0.0.1:4317
KEI_DIAGNOSTICS_SAMPLE_RATIO=0.25
KEI_DIAGNOSTICS_MAX_QUEUE_SIZE=512
KEI_DIAGNOSTICS_MAX_BATCH_SIZE=64
KEI_DIAGNOSTICS_BATCH_INTERVAL=1s
KEI_DIAGNOSTICS_EXPORT_TIMEOUT=5s
KEI_DIAGNOSTICS_RETRY_INITIAL_INTERVAL=500ms
KEI_DIAGNOSTICS_RETRY_MAX_INTERVAL=5s
KEI_DIAGNOSTICS_RETRY_MAX_ELAPSED=30s
```

`http://` is accepted only for `localhost` or an IP loopback address and means
cleartext OTLP/gRPC, normally port 4317. Remote endpoints require `https://`;
TLS uses the system trust store. User info, path, query, and fragment are
rejected. Optional credentials are supplied in
`KEI_DIAGNOSTICS_OTLP_HEADERS` as comma-separated `key=value` pairs; header
values are never included in diagnostics. The setting is customer/runtime
owned and must point to an approved customer-controlled collector, not a Kei
control-plane or audit endpoint.

`ConfigFromEnv` returns disabled when the endpoint is absent. Callers must
construct the exporter explicitly and shut it down with a deadline. Invalid
configuration is returned as a bounded error; callers must not log raw header
values or use an invalid configuration to alter authorization or audit.

## Data and delivery contract

The current typed event is `ToolOutcome`. Its accepted fields are the supported
harness identifier, a bounded tool identifier, observed `success`, `error`, or
`unknown` completion, a bounded error code, and (when measured) duration. Hook
log records omit `duration_ms` because the verified Claude Code, Codex, and
OpenCode callback payloads do not carry a verified duration. It has no fields for
arguments, results, prompts, responses, commands, URLs, credentials, exception
text, or arbitrary attributes. An authorization decision or missing completion
hook must not be converted into a tool outcome. A W3C `traceparent` can be
extracted for correlation only; it carries no Kei identity or authorization.
The configured sampling ratio is authoritative even if an incoming parent sets
the W3C sampled flag.

The SDK trace processor and the OTLP log queue are bounded independently. The
log queue drops diagnostics when full; the trace SDK may also drop when its
queue fills. Export is asynchronous, with bounded batch size, per-attempt
export timeout, exponential retry, and a maximum elapsed retry window. A
collector outage or full queue can lose diagnostic data, but cannot delay or
change the tool result, policy decision, or required audit delivery. Shutdown
is best-effort and deadline-bound. Diagnostics may be sampled; audit remains
complete and unsampled.

`RecordToolOutcome` emits `tool.execution` spans and structured OTLP logs for
callers that explicitly use the span API. Harness hooks use the separate
`RecordToolOutcomeLog` method, which emits sampled structured OTLP logs only,
with `harness.name`, `tool.name`, `tool.operation`, `operation.outcome`, and
bounded `error.code` where observed. It omits duration and trace/span context.
Resource identity
contains only `service.name`; tenant scope must not be asserted by event
attributes. This package does not configure retention: the collector/backend
owner must apply the approved short retention and access policy.
