# Harness tracing coverage and gaps

Status: repository evidence review for HAI-1301 / TSK-263. This is a coverage
matrix, not a claim of end-to-end support for every release of a harness. The
checked-in fixtures/tests described below are deterministic local evidence;
interactive harness behavior is only called live-tested where explicitly
noted.

## Coverage matrix

| Harness | Version evidenced | Lifecycle/result correlation | Permission / rejection evidence | Exact evidence and confidence |
| --- | --- | --- | --- | --- |
| Claude Code | **Unpinned** in this checkout: fixture has no product version metadata. | `session_id` + `tool_use_id` are stored from pre and used to pair post/failure hooks. `PostToolUseFailure` sets `failed`; a `Stop`/`SessionEnd` closes undecided calls. Permission events correlate by session, tool, and args digest and select the oldest pending match, not by native tool-use ID. | `PermissionRequest` records `ask`; `PermissionDenied` records `deny`. An asked call later closed without a post is emitted as denied. | `internal/hooks/claude_decisions.go` (`handleClaudePreToolUse`, `handleClaudePostToolUse`, permission handlers, close logic); `internal/hooks/claude_decisions_test.go` and `internal/hooks/testdata/claude_decisions/*.json`. Strong implementation/test evidence for modeled hooks; **no version-pinned live product test established here**. Matching on tool+digest can be ambiguous for concurrent identical calls. |
| Codex | **0.162.1** for the hook stdin schema fixtures (source comment cites `codex-rs/hooks/schema/generated`); no separate live CLI version stated. | Pre/post carry the same `session_id` and `tool_use_id` in fixtures. SessionStart/Stop/SessionEnd are accepted as lifecycle inputs but yield no tool record. `PostToolUse` is a success-only signal; this repo deliberately does not infer failure/denial for missing post records. | Pre hook can record a native decision; repo has tests for native execpolicy mapping. No paired product rejection/result fixture proves a user-rejected call’s terminal outcome. | `internal/hooks/harness_payloads_test.go` (version comment and golden runner); `internal/hooks/testdata/hooks/codex/{pre-tool-use,post-tool-use,session-start,stop,session-end}.*`; `internal/hooks/permissions.go` (`handleSessionEvent` comment); `internal/hooks/codex_native_decision_test.go`. Fixture/schema and unit-test evidence, **not an end-to-end live rejection test**. |
| OpenCode | **1.19.0** for plugin-hook envelope fixtures in the current repo. Separately, the TSK-261 POC records a live smoke on CLI **1.18.32** with plugin/SDK **1.18.5**; these versions differ and are not interchangeable. | Current fixtures pair `tool.execute.before`/`after` by session and tool-use ID. Post is recorded as executed, but the hook `after` shape has no explicit success/error status. | `permission.ask` and `permission.replied` fixtures include call correlation; rejected permission maps to `denied`. Current fixtures prove the callback projection, not interactive UI completion. | `internal/hooks/harness_payloads_test.go`; `internal/hooks/testdata/hooks/opencode/{tool-execute-before,tool-execute-after,permission-ask,permission-replied}.*`. For separate POC live evidence and limits see the read-only TSK-261 document at `/Users/colinobrien/Developer/kei-project/.worktrees/t261-correlated-tracing/docs/harness-tracing-poc.md`: local mock-provider success/failure smoke on 1.18.32; rejection callback replay, **not** interactive user-reject UI. |
| Pi | **Unpinned / unavailable**: no Pi tool-hook payload/version fixture in this checkout. | Repo test accepts a synthetic session-level `pi.session` record; this is not a paired tool-call lifecycle or result. No Pi pre/post correlation is demonstrated. | No Pi permission/rejection payload or flow is demonstrated. | `internal/hooks/permissions_test.go` (`TestHookPiSessionEventReportsHarnessTool`, synthetic input); `internal/hooks/permissions.go` accepts kind `pi`. These show the generic reporter accepts a session event only, **not a Pi adapter/product integration**. No paired fixture, version pin, or live validation. |
| Cursor | **Unpinned**: fixture has no product version metadata. | A pre-phase fixture has session and tool-use IDs, but there is no paired result/post fixture or result/error field. | Fixture has `native_decision: deny`, showing the reporter records a pre-call deny value; no live rejection or terminal outcome is validated. | `internal/hooks/testdata/hooks/cursor.json`; `internal/hooks/permissions_test.go` fixtures/reporter tests. Fixture-level input/output evidence only; **no version-pinned live validation**. |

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
  Claude Code, Cursor, and Pi are unpinned here. The POC's OpenCode 1.18.32
  smoke (with plugin/SDK 1.18.5) is separate historical evidence, not validation
  of the 1.19.0 fixture version.
- **Content exclusions:** this document and the TSK-261 span projection do not
  require or parse chat history/transcripts, prompts, tool arguments, commands,
  tool outputs, or arbitrary error text. The POC projection uses allowlisted
  outcome/error labels and excludes those raw contents. This does **not** mean
  every existing audit path has no argument-derived data: the repo reporter
  records an args digest and can include encrypted argument ciphertext under
  its existing audit contract. The matrix does not reproduce any such content.
- No live external model call was made for this coverage review. The only live
  OpenCode/model-related result cited is the separately documented TSK-261
  local mock-provider smoke; its POC and test setup are not changed by this
  task. The POC is not a production collector or central-delivery validation.

## Source boundary

This document summarizes current checkout code, fixtures, and tests, plus the
read-only TSK-261 POC document at
`/Users/colinobrien/Developer/kei-project/.worktrees/t261-correlated-tracing/docs/harness-tracing-poc.md`.
No files in that worktree were changed. No chat-history parsing or live
external model calls are part of this task.
