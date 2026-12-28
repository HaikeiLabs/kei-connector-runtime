# Harness tracing coverage and gaps

This is a coverage matrix, not a claim of end-to-end support for every release
of a harness. The checked-in fixtures/tests described below are deterministic
repository evidence; interactive harness behavior is only called live-tested
where explicitly noted.

## Coverage matrix

| Harness | Version evidenced | Lifecycle/result correlation | Permission / rejection evidence | Exact evidence and confidence |
| --- | --- | --- | --- | --- |
| Claude Code | **Unpinned** in this checkout: fixture has no product version metadata. | `session_id` + `tool_use_id` are stored from pre and used to pair post/failure hooks. `PostToolUseFailure` sets `failed`; a `Stop`/`SessionEnd` closes undecided calls. Permission events correlate by session, tool, and args digest and select the oldest pending match, not by native tool-use ID. | `PermissionRequest` records `ask`; `PermissionDenied` records `deny`. An asked call later closed without a post is emitted as denied. | `internal/hooks/claude_decisions.go` (`handleClaudePreToolUse`, `handleClaudePostToolUse`, permission handlers, close logic); `internal/hooks/claude_decisions_test.go` and `internal/hooks/testdata/claude_decisions/*.json`. Strong implementation/test evidence for modeled hooks; **no version-pinned live product test established here**. Matching on tool+digest can be ambiguous for concurrent identical calls. |
| Codex | **0.162.1** for the hook stdin schema fixtures (source comment cites `codex-rs/hooks/schema/generated`); no separate live CLI version stated. | Pre/post carry the same `session_id` and `tool_use_id` in fixtures. SessionStart/Stop/SessionEnd are accepted as lifecycle inputs but yield no tool record. `PostToolUse` is a success-only signal; this repo deliberately does not infer failure/denial for missing post records. | Pre hook can record a native decision; repo has tests for native execpolicy mapping. No paired product rejection/result fixture proves a user-rejected call’s terminal outcome. | `internal/hooks/harness_payloads_test.go` (version comment and golden runner); `internal/hooks/testdata/hooks/codex/{pre-tool-use,post-tool-use,session-start,stop,session-end}.*`; `internal/hooks/permissions.go` (`handleSessionEvent` comment); `internal/hooks/codex_native_decision_test.go`. Fixture/schema and unit-test evidence, **not an end-to-end live rejection test**. |
| OpenCode | **1.19.0** for legacy plugin-hook fixtures; **2.6.6** for the V2 plugin runtime exercised locally. | V2 `tool.execute.after` provides a bounded status of `completed` or `error`; only the mapped `execution_outcome` is sent to the runtime hook. Result/error payloads are not read. Legacy V1 or unrecognized status remains unknown. | `permission.ask` and `permission.replied` fixtures include call correlation; rejected permission maps to `denied`. Current fixtures prove callback projection, not interactive UI completion. | `internal/hooks/harness_payloads_test.go`; `internal/hooks/testdata/hooks/opencode/{tool-execute-before,tool-execute-after,permission-ask,permission-replied}.*`; V2 status contract and generated plugin tests in kei-cli. This is fixture and local plugin evidence, not interactive user-rejection validation. |
| Pi | **Unpinned**: no Pi product version or extension fixture is pinned in this checkout. | The runtime accepts tokenless start/end lifecycle signals from the Pi extension, pairs by `trace_session_id` + `agent_run_id`, and exports one root `agent.run` span only after a valid end. The runtime generates independent OTel IDs; Kei UUIDv7s are correlation attributes only. No parentage or synthetic end is inferred. | Lifecycle-only; this is not permission/rejection or tool-call coverage. | `internal/diagnostics/pi_run_span.go`, `runtime/pi_run_lifecycle_socket_test.go`, and `internal/diagnostics/pi_run_span_test.go`. Deterministic runtime contract/transport tests; **no live Pi or production endpoint validation**. |
| Cursor | **Unpinned**: fixture has no product version metadata. | A pre-phase fixture has session and tool-use IDs, but there is no paired result/post fixture or result/error field. | Fixture has `native_decision: deny`, showing the reporter records a pre-call deny value; no live rejection or terminal outcome is validated. | `internal/hooks/testdata/hooks/cursor.json`; `internal/hooks/permissions_test.go` fixtures/reporter tests. Fixture-level input/output evidence only; **no version-pinned live validation**. |

## Opt-in content-free lifecycle log coverage

Claude Code, Codex, and OpenCode completion callbacks are projected using only
the outcome certainty each callback provides. Customer OTLP remains controlled
by `KEI_DIAGNOSTICS_OTLP_ENDPOINT`; first-party delivery requires the daemon's
fresh, cached control-plane eligibility snapshot and is vetoed by
`KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true`. They enter separate, bounded,
best-effort log queues. Pi lifecycle spans use a separate strict tokenless
Unix-socket contract and the daemon's authenticated first-party trace route;
this does not establish Pi tool-completion or permission/rejection coverage.
Cursor and other harnesses remain unwired.
This implementation does not emit spans or trace IDs from harness hooks, does
not change audit spool/flush behavior, and does not export arguments, results,
commands, paths, permissions, or callback payloads.

| Harness | Diagnostic log projection | Fields intentionally omitted / unsupported |
| --- | --- | --- |
| Claude Code | `PostToolUse` → `success`; `PostToolUseFailure` → `error` with bounded `execution_failed`. | Permission outcomes are not execution outcomes. Duration is not measured; callback text, args/results, IDs, paths, and trace context are not exported. |
| Codex | `PostToolUse` → `success` (success-only signal). | Failure is not inferred from a missing post callback. Duration is not measured; callback text, args/results, IDs, paths, and trace context are not exported. |
| OpenCode | V2 `tool.execute.after` (`phase=post`) `status=completed` → `success`; `status=error` → `error` with bounded `execution_failed`. V1, missing, and unrecognized status → `unknown`. | Only the bounded status mapping is used; raw result/error contents are never read or exported. Duration is not measured; callback text, args/results, IDs, paths, and trace context are not exported. |

The log-only exporter method applies customer sampling where configured, emits
no span or trace/span context, omits unsupported duration, and uses the separate
bounded queue. Hook shutdown is deadline-bound (100 ms); logs may be dropped.
Exporter configuration, enqueue, and shutdown failures are ignored by hook
execution. The existing complete audit spool/flush path remains unchanged. The
independent first-party HTTP JSON sink matches the `d078c7e` service profile at
the fixed `https://runtime.haikeilabs.com/v1/logs` route, with installation-token
auth, queue 64, batches 16, a 500 ms budget, and at most two attempts. Hooks
relay only a strict content-free event over the owner-only Unix socket; the
daemon checks fresh eligibility and is the only process that uses the runtime
token for this sink. It does not apply customer sampling settings. See
[diagnostics-otlp.md](diagnostics-otlp.md) for the exact profile, privacy
exclusions, and credential routing. No remote service API is changed.

## Interpretation and boundaries

- **Correlation is not universal.** A lifecycle/result label is only as reliable
  as the adapter's paired events and IDs. Missing terminal events stay missing;
  absent or unrecognized status must not be upgraded to success or failure by
  inference. Claude's permission callbacks are matched by session/tool/argument
  digest and can be ambiguous for overlapping identical calls. Codex's post
  hook is success-only. OpenCode V2 reports a bounded completion status; V1 and
  older envelopes without it remain unknown.
- **Kei visibility is not complete.** Calls made directly by a harness or
  subprocess without passing through the Kei integration/authorization path may
  be missed. These records are not a complete inventory of all model or tool
  activity.
- **Version pins mean evidence versions, not compatibility promises.** Only
  Codex 0.162.1 and OpenCode 1.19.0/2.6.6 are stated for current fixture and
  V2 runtime evidence.
  Claude Code, Cursor, and Pi are unpinned here.
- **Content exclusions:** this document does not require or parse chat
  history/transcripts, prompts, tool arguments, commands, tool outputs, or
  arbitrary error text. Existing audit paths can still carry argument-derived
  data: the repo reporter records an args digest and may include encrypted
  argument ciphertext under its existing audit contract. This matrix does not
  reproduce that content.
- No live external model call was made for this coverage review. The fixture
  and test observations above are not end-to-end validation of live product
  behavior or a production collector/delivery path.

## Source boundary

This document summarizes repository code, fixtures, and tests. It contains no
machine-specific file paths. No chat-history parsing or live external model
calls are part of this coverage review.
