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
| OpenCode | **1.19.0** for plugin-hook envelope fixtures in this repo. | Current fixtures pair `tool.execute.before`/`after` by session and tool-use ID. Post is recorded as executed, but the hook `after` shape has no explicit success/error status. | `permission.ask` and `permission.replied` fixtures include call correlation; rejected permission maps to `denied`. Current fixtures prove the callback projection, not interactive UI completion. | `internal/hooks/harness_payloads_test.go`; `internal/hooks/testdata/hooks/opencode/{tool-execute-before,tool-execute-after,permission-ask,permission-replied}.*`. This is fixture evidence, not interactive user-rejection validation. |
| Pi | **Unpinned / unavailable**: no Pi tool-hook payload/version fixture in this checkout. | Repo test accepts a synthetic session-level `pi.session` record; this is not a paired tool-call lifecycle or result. No Pi pre/post correlation is demonstrated. | No Pi permission/rejection payload or flow is demonstrated. | `internal/hooks/permissions_test.go` (`TestHookPiSessionEventReportsHarnessTool`, synthetic input); `internal/hooks/permissions.go` accepts kind `pi`. These show the generic reporter accepts a session event only, **not a Pi adapter/product integration**. No paired fixture, version pin, or live validation. |
| Cursor | **Unpinned**: fixture has no product version metadata. | A pre-phase fixture has session and tool-use IDs, but there is no paired result/post fixture or result/error field. | Fixture has `native_decision: deny`, showing the reporter records a pre-call deny value; no live rejection or terminal outcome is validated. | `internal/hooks/testdata/hooks/cursor.json`; `internal/hooks/permissions_test.go` fixtures/reporter tests. Fixture-level input/output evidence only; **no version-pinned live validation**. |

## Opt-in content-free lifecycle log coverage (TSK-273)

When `KEI_DIAGNOSTICS_OTLP_ENDPOINT` is explicitly set, `kei-proxy hook`
projects only these observed terminal callbacks to the separate, bounded,
best-effort OTLP log queue. This implementation does not emit spans or trace
IDs from harness hooks, does not change audit spool/flush behavior, and does
not export arguments, results, commands, paths, permissions, or callback
payloads.

| Harness | Diagnostic log projection | Fields intentionally omitted / unsupported |
| --- | --- | --- |
| Claude Code | `PostToolUse` → `success`; `PostToolUseFailure` → `error` with bounded `execution_failed`. | Permission outcomes are not execution outcomes. Duration is not projected; callback text, args/results, IDs, paths, and trace context are not exported. |
| Codex | `PostToolUse` → `success`, consistent with the success-only hook schema. | No failure/rejection is inferred from missing post or lifecycle events. Duration, IDs, permission decisions, and trace context are not exported. |
| OpenCode | `phase=post` → `unknown` because the observed after callback has no result status. | No success/failure is inferred. Duration, IDs, permission decisions, and trace context are not exported. |
| Pi, Cursor, other registered harnesses | No lifecycle outcome log. | The existing evidence does not verify paired terminal callbacks; no outcome is inferred. |

The log-only exporter method applies the existing sample ratio, emits no span or
trace/span context, omits unsupported duration, and uses the separate bounded
queue. Hook shutdown is deadline-bound (100 ms); logs may be dropped. Exporter
configuration, enqueue, and shutdown failures are ignored by hook execution.
The existing complete audit spool/flush path remains unchanged. These logs use
an explicitly configured OTLP endpoint; this work does not establish an
ADR-045 tenant-scoped Kei ingestion/query surface (TSK-272 planning is active,
but its API and auth contract remain unapproved), wire a new API, or alter
TSK-271's fixture-backed status.

## Interpretation and boundaries

- **Correlation is not universal.** A lifecycle/result label is only as reliable
  as the adapter's paired events and IDs. Missing terminal events stay missing;
  an absent result must not be upgraded to success or failure by inference.
  Claude's permission callbacks are matched by session/tool/argument digest and
  can be ambiguous for overlapping identical calls. Codex's post hook is
  success-only. OpenCode's current `after` audit envelope alone has no explicit
  result status.
- **Kei visibility is not complete.** Calls made directly by a harness or
  subprocess without passing through the Kei integration/authorization path may
  be missed. These records are not a complete inventory of all model or tool
  activity.
- **Version pins mean evidence versions, not compatibility promises.** Only
  Codex 0.162.1 and OpenCode 1.19.0 are stated for current repo fixture schemas.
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
