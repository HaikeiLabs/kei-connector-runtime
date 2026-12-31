# Runtime diagnostic OTLP export

`internal/diagnostics` is an opt-in diagnostic exporter primitive for runtime
lifecycle signals. It is deliberately separate from the decision-audit spool,
audit collector, and policy authorization result. It emits only observed
tool-call lifecycle callbacks (with outcomes only where supported) through
customer OTLP/gRPC or separately opted-in first-party OTLP/HTTP JSON; it does
not create or modify audit rows. The hook integration supports Claude Code,
Codex, and OpenCode projections; the local socket relay additionally accepts
Pi's bounded tool-completion projection.
It constructs a customer log-only exporter only when
`KEI_DIAGNOSTICS_OTLP_ENDPOINT` is set. First-party delivery is handled by the
runtime daemon and requires fresh daemon-cached control-plane eligibility; it
is off by default. Pi agent lifecycle start/end records use a separate strict
Unix-socket route; only the daemon creates and exports a completed root span.
Hooks do not create OTel IDs. Customer export shuts down with a 100 ms caller
deadline; export may be dropped when that deadline or the bounded queue is
exhausted.

## First-party harness diagnostics (admin-controlled eligibility)

The runtime daemon refreshes effective first-party diagnostics eligibility
from the control plane with its normal `whoami` refresh and serves the cached
eligibility boolean over its owner-only Unix socket. The organization mode is
`opt_in` by default or `enabled`; `enabled` covers all configured agents and
installations. Under `opt_in`, an agent opt-in covers that agent's
installations, while an installation opt-in covers only that installation;
these grants are additive. Switching from `enabled` to `opt_in` removes inherited coverage but
preserves explicit agent and installation opt-ins. Hooks make no control-plane
request; an absent daemon, missing snapshot, or snapshot older than ten minutes
fails closed. `KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true` unconditionally
vetoes first-party delivery in the daemon, even when admin settings enable it.
Hooks submit strict content-free events over the owner-only mode-0600 Unix
socket. Tool outcomes use `kei.first-party-tool-outcome/v1`; Pi lifecycle uses
`kei.first-party-run-lifecycle/v1` with exact fields `harness=pi`, `event=start|end`,
UUIDv7 `trace_session_id` and `agent_run_id`, UTC `observed_at`, and optional
bounded `outcome` on end only. Pi does not receive runtime configuration or
`KEI_RUNTIME_TOKEN`, and does not contact the first-party HTTPS endpoint. The
daemon checks cached eligibility on receipt and again before delivery; missing
or stale policy and local opt-out drop events. For this sink, the runtime token is
used only by the daemon's first-party exporter. Missing tokens and OpenShell placeholder
credentials disable that exporter. The socket payload is limited to this shape:

```json
{"schema":"kei.first-party-tool-outcome/v1","harness":"codex","tool_name":"shell","outcome":"success"}
```

For Pi only, the tool-outcome socket payload may also carry the active
`trace_session_id` and `agent_run_id` UUIDv7 pair. The runtime accepts that
reference only when it exactly matches a currently paired Pi lifecycle start;
missing, malformed, or stale references produce an uncorrelated log event.
These fields are correlation metadata, not identity or authorization, and are
not rendered by the Console.

Daemon delivery is exclusively HTTPS POST to
`https://runtime.haikeilabs.com/v1/logs`, with OTLP/HTTP JSON and
`Authorization: Bearer <installation token>`. The URL cannot be overridden;
redirects are refused. Customer endpoint/header and generic `OTEL_*` settings
do not affect this sink. The token is never copied to the customer gRPC
exporter's headers. Both sinks can be enabled independently or together.

The exact service profile is `kei-observability` commit `d078c7e`:

- Resource: `service.name=kei-connector-runtime`, `service.namespace=kei`.
- Scope: `kei-connector-runtime/diagnostics`.
- Body: `<harness>.tool_execution_end`, where `harness` is exactly
  `claude-code`, `codex`, `opencode`, or `pi`.
- Attributes: `event.name=tool_execution_end`, `kei.harness.name`, bounded
  `kei.tool.name`, and `operation.outcome`.
- Claude Code: observed `PostToolUse` maps to success (INFO/9); observed
  `PostToolUseFailure` maps to error (ERROR/17), with
  `error.category=tool_execution` and `error.code=execution_failed`.
- Codex: observed `PostToolUse` maps to success (INFO/9). Its hook is
  success-only; a missing post is not failure or denial.
- OpenCode: observed V2 `tool.execute.after` (`phase=post`) maps its bounded
  `status=completed|error` to success (INFO/9) or error (ERROR/17). Only the
  derived `execution_outcome=success|error` is sent to the runtime hook parser;
  legacy V1 callbacks or unrecognized/missing statuses remain unknown. Raw
  result and error payloads are never read or forwarded.
- Pi tool completion: observed `tool_execution_end` maps its explicit
  `isError` boolean to success or error; absent/unknown `isError` maps to
  unknown. This log relay accepts no policy events, duration, runtime-session
  identifiers, result-derived fields, or arbitrary attributes. Pi outcomes may
  carry an exact active run reference solely for log-to-trace correlation.
- Unsupported/missing events and permission callbacks emit nothing. No
  synthetic policy decisions, prompts, args, results, paths, or raw errors are
  sent. Tool-outcome records contain no spans or OTel trace IDs. Pi lifecycle
  spans are separate: they are root `agent.run` spans, use runtime-generated
  OTel IDs, and carry only the two UUIDv7 correlation attributes. Process spans
  are created only for `kei-proxy spawn --harness claude-code|codex|opencode -- ...`.
  Each is one explicitly tagged process invocation, not a turn, and ends with
  only `kei.process.exit.class`: `normal`, `nonzero`, `signal`, or `launch_failure`.
  Generic spawn remains a context carrier. Invalid, missing, expired, replayed,
  mismatched, or unavailable context never blocks the child and yields no linked
  span. Nested launches use runtime-minted child run keys. No argv, environment
  values, output, prompts, raw errors, or handle/parent IDs are exported. Pending starts are retained
  for a bounded seven-day pairing window, aligned with the maximum diagnostics
  window; longer unmatched starts are discarded without exporting a span. The
  exporter exposes `ExpiredUnmatchedStarts()` as a content-free, process-local
  cumulative drop count for tests and local diagnostics; it resets on process
  restart and is not shipped as telemetry.

The daemon's separate in-memory queue holds 64 records and drops new records
when full. Batches contain at most 16 records, with a 500 ms total request/retry
budget and at most two attempts. Transport failures, HTTP 429, and HTTP 5xx may
retry; other statuses are dropped. Shutdown drains best-effort within 500 ms.
There is no disk spool or delivery guarantee. A hook's local socket request is
bounded to 100 ms; failures never change hook exit status, authorization, or
required audit behavior. Customer delivery's existing 100 ms shutdown
deadline, audit spool/collector, decision inference, and flush mapping remain
unchanged.

## Local delivery status

Run `kei-proxy telemetry` (or `kei-proxy telemetry --json`) to read the daemon's
first-party eligibility and delivery state. The command uses only the owner-only
Unix socket; it does not read the runtime credential, contact the control plane,
or generate an event. The response contains the cached eligibility state and
refresh time, local opt-out and credential-availability flags, valid callbacks
received by the daemon, and bounded queue/attempt/accept/failure counters and
timestamps since daemon startup. It never includes event attributes, event
names, IDs, credentials, raw errors, or response bodies. A successful HTTP
response is counted as accepted only after the ingest service's Loki write
succeeds.

The `run_spans` section separately reports whether the Pi exporter is
configured, aggregate lifecycle receipt/rejection and pairing counts, pending
starts, export attempts/accepts/failures, the latest bounded result and HTTP
status, and process-local timestamps. It has no run or trace identifiers and
never reports raw error text or response bodies. This status is available only
through the owner-only local socket. Counters reset when the daemon restarts.

A zero `records_received` count means no valid first-party diagnostic callback
reached the daemon since startup. A zero run-span `events_received` count means
no Pi lifecycle event reached the exporter; it does not prove whether Pi
observed a run or whether its local socket request succeeded. The CLI does not
synthesize a probe event.

## Customer enablement and destination

No customer endpoint means no customer exporter setup or connection. The exporter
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

## Customer data and delivery contract

The current typed event is `ToolOutcome`. The local first-party wire request
contains only its schema, supported harness identifier, bounded tool
identifier, observed `success`, `error`, or `unknown` completion, and optional
bounded error code. Its accepted fields otherwise include (when measured)
duration. The
Claude Code, Codex, and OpenCode hook projections omit `duration_ms`; duration
is not measured by these callbacks. It has no fields for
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
callers that explicitly use the span API. Harness hooks use the
separate `RecordToolOutcomeLog` method, which emits sampled structured OTLP
logs only, with `harness.name`, `tool.name`, `tool.operation`,
`operation.outcome`, and bounded `error.code` where observed. It omits duration
and trace/span context.
Resource identity
contains only `service.name`; tenant scope must not be asserted by event
attributes. This package does not configure retention: the collector/backend
owner must apply the approved short retention and access policy.
