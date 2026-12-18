# Outcome vocabulary for audit and diagnostics

Status: decided by the owner with Colin, 2026-12-17. The vocabulary is in
`internal/outcome`; the audit flush uses it from I3 on. Refs: ADR-054 (I3,
[HAI-1418](https://linear.app/haikeilabs/issue/HAI-1418)), leaf package
[HAI-1408](https://linear.app/haikeilabs/issue/HAI-1408).

The runtime has one list of tool-call outcomes, in `internal/outcome`. The
audit flush (ADR-054 I3) and the diagnostics exporter both take their values
from it, so the two never disagree on a spelling.

## Today

`internal/outcome` (a leaf package: it imports nothing from `internal/`) has:

- `Outcome`: `success`, `error`, `unknown`.
- `ErrorCode`: `timeout`, `cancelled`, `execution_failed`, `unavailable`,
  `unknown`.

There is no error category. The package comment says an outcome must not be
synthesized from an authorization decision. The diagnostics exporter
(`ToolOutcome.valid()` in `internal/diagnostics`, and the first-party
per-harness rules in `first_party.go`) validates every event against this
list.

## What ADR-054 needs

- The outcomes `denied` and `cancelled`.
- An error category: `policy`, `tool`, `transport`, `timeout` or `internal`.
- A deny is recorded as `denied` with category `policy`.
- Raw error text is never sent. Only the bounded values below go on the wire.

## The consolidated vocabulary

| Type | Values |
|---|---|
| `Outcome` | `success`, `error`, `denied`, `cancelled`, `unknown` |
| `ErrorCategory` (new) | `policy`, `tool`, `transport`, `timeout`, `internal` |
| `ErrorCode` (unchanged) | `timeout`, `cancelled`, `execution_failed`, `unavailable`, `unknown` |

- `unknown` means no completion was observed. On the audit wire the `outcome`
  field is omitted, not sent as `unknown`.
- An error that matches no known case uses the code `unknown`, not the spec's
  `other`. These codes are already on the diagnostics wire and in
  kei-observability, so renaming one would break a consumer for no gain.

### Mapping

One function, `outcome.Classify(...)`, turns what the runtime observed into
the three values. Rows are checked in this order; the first match wins.

| Observed | Outcome | ErrorCategory | ErrorCode |
|---|---|---|---|
| Policy deny | `denied` | `policy` | (none) |
| Cancelled | `cancelled` | (none) | `cancelled` |
| Timed out | `error` | `timeout` | `timeout` |
| Transport failure | `error` | `transport` | `unavailable` |
| Non-zero exit | `error` | `tool` | `execution_failed` |
| Any other error | `error` | `internal` | `unknown` |
| Completed, exit 0, no error | `success` | (none) | (none) |
| No completion observed | `unknown` | (none) | (none) |

## Unchanged

- Diagnostics validation stays strict. `ToolOutcome.valid()` still accepts
  only `success`, `error` and `unknown`, so diagnostics never emits `denied` or
  `cancelled`. A policy decision is still not a diagnostics tool outcome.
- The first-party diagnostics attribute `error.category=tool_execution` is a
  kei-observability log attribute, not an `ErrorCategory` value, and does not
  change.
- `ErrorCode` values and their spellings.

What changes is the package comment. It no longer forbids an outcome from a
policy decision. It says instead that `denied` is the audit record of a deny,
and that diagnostics does not accept it.

## Where each record's observation comes from (I3)

- **Socket decision:** a deny is `denied`/`policy`. An allow observes no
  completion, so no outcome is sent.
- **Hook decision or permission reply:** a native `deny` or `denied` is
  `denied`/`policy`.
- **Hook post record:** the hook writes a `result` object with bounded
  values only: `exit_code`, `timed_out`, `interrupted` and `duration_ms`.
  - Claude Code `PostToolUse` gives a success result with `duration_ms`.
  - Claude Code `PostToolUseFailure` keeps only these values from the
    payload: the exit status from the documented `Exit code N` first line of
    `error`, a `Command timed out after` line, `is_interrupt` and
    `duration_ms`. The error text itself is never written.
  - Codex `PostToolUse` fires only on success, so it gives a success result.
  - OpenCode's after callback does not say whether the call succeeded, so
    its post record has no result and no outcome is sent.
- **Pre records, and post records without a result:** no completion was
  observed, so the outcome fields are omitted.

The collector stamps the fields at flush time. It sends them only when the
catalog advertises `outcome_v1`, and removes them otherwise. A failure with
no exit status, timeout or interrupt is an unrecognised error:
`error`/`internal` + `unknown`.

## What uses it

- The audit flush mapper (I3) calls `outcome.Classify(...)` once per tool call
  and writes `outcome`, `error_category` and `error_code`.
- Diagnostics keeps using the same constants through its aliases in
  `internal/diagnostics`.

## Follow-up

The kei spec (`docs/eng-specs/id-through-line.md` in HaikeiLabs/kei) will be
amended to say `unknown` instead of `other`.
