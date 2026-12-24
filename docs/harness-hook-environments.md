# Harness hook environments and the spawned parent

A harness marks its audit records as a spawned child of a parent agent only
when the hook process can see three environment variables:
`KEI_PARENT_INSTALLATION_ID`, `KEI_PARENT_TRACE_SESSION_ID` and
`KEI_PARENT_AGENT_RUN_ID` (the launch interface in
`docs/eng-specs/spawned-harness-subagent.md` §3 of HaikeiLabs/kei; the hook
spools them as the record's `spawned_by` field, see
`internal/hooks/spawned_parent_test.go`). This page records, per harness,
whether the harness really passes its environment to hook processes, with the
evidence and its source. The deterministic in-repo evidence is the
fixture-driven test `internal/hooks/spawned_env_test.go` with real-shape
payloads under `internal/hooks/testdata/hooks/` — it pins that a payload plus
the three variables produces `spawned_by`, and that without them the record is
byte for byte today's output. Whether a harness passes its environment at all
is a product behavior that no repository test can prove, so each row below
also cites live command output from the machine this was checked on, or the
harness's own source or documentation.

Findings checked 2026-12-24. "Hook surface" is how each harness is told to
run `kei-proxy hook <kind>`.

## Summary

| Harness | Version tested | Hook surface | Passes its environment to hooks? | Gap |
| --- | --- | --- | --- | --- |
| Claude Code | 2.1.357 | `hooks` in `.claude/settings.json` (project) or `~/.claude/settings.json`; command hooks on `SessionStart`, `PreToolUse`, `PostToolUse`, and friends | **Yes, confirmed live** | none for the parent variables |
| Codex | codex-cli 0.179.0 | `hooks.json` in `CODEX_HOME`; command hooks on `PreToolUse` (matcher `*`), `PostToolUse`, `SessionStart`, `Stop`, `SessionEnd` | **Yes, confirmed live** | a hook only runs after it is trusted (see below); an untrusted hook means no records at all, not wrong parentage |
| Cursor | cursor-agent 2026.10.22 | `hooks.json` in `~/.cursor`; command hooks on `preToolUse`, `postToolUse`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile` | **Yes, confirmed live** | Kei does not support Cursor as a harness (owner decision, 2026-12-15); the hook is report-only and Cursor's ask/deny handling has known product issues |
| OpenCode | 2.4.5 | the `kei-audit.js` plugin (installed by kei-cli) runs in-process and spawns `kei-proxy hook opencode` | **Yes, confirmed live** | none for the parent variables; the guarantee comes from the plugin's spawn call, so a replacement plugin that passes a custom environment would drop it |

## Per-harness evidence

### Claude Code — passes its environment (live)

Command: a `SessionStart` command hook writing `/usr/bin/env` to a file,
Claude Code started non-interactively with the three `KEI_PARENT_*` variables
set on its command line. The dump contained all three variables verbatim, plus
the documented `CLAUDE_*` additions (`CLAUDE_PROJECT_DIR`, `CLAUDE_CODE_SESSION_ID`,
and others). Checked 2026-12-24 on claude 2.1.357 (`claude --version`), signed
in via claude.ai.

- Hook surface: `.claude/settings.json` `"hooks"` with command-type hooks.
- Source: the hooks reference at `https://code.claude.com/docs/en/hooks-reference`
  (not fetched during this check; the live command output above is the primary
  evidence), and the local command output kept from the run.
- Every Claude hook type spawns its command the same way, so the `PreToolUse`
  hook that reports tool calls sees the same environment. The fixture
  `internal/hooks/testdata/hooks/claude/pre-tool-use.json` is the real-shape
  `PreToolUse` stdin (session id, transcript path, cwd, hook event name, tool
  name, tool input, tool use id, permission mode).

### Codex — passes its environment (live)

Command: a `PreToolUse` hook (matcher `*`) in a test `CODEX_HOME`'s
`hooks.json` writing `/usr/bin/env` to a file; `codex exec` ran one shell tool
call with the three `KEI_PARENT_*` variables set. The dump contained all three
variables verbatim. Checked 2026-12-24 on codex-cli 0.179.0 (`codex --version`),
logged in with ChatGPT.

- Hook surface: `hooks.json` in `CODEX_HOME`, `{"hooks": {"PreToolUse":
  [{"matcher": "*", "hooks": [{"type": "command", "command": ..., "timeout":
  5}]}], ...}}` — the shape kei-cli renders (`internal/harness/codex.go` in
  HaikeiLabs/kei-cli). The stdin schema is pinned by the fixtures under
  `internal/hooks/testdata/hooks/codex/` (schema source comment in
  `harness_payloads_test.go` cites the Codex hooks schema of an earlier
  release; the payload shape was unchanged for these events at 0.179.0).
- Gap — hook trust: Codex runs a command hook only after the hook is trusted
  (`codex exec --help` documents `--dangerously-bypass-hook-trust` for
  automation that vets hook sources; trust is persisted per hook as a
  `trusted_hash` under `[hooks.state]` in `config.toml`). During this check an
  untrusted hook in a fresh `CODEX_HOME` silently never ran — no env dump, no
  record. For Kei this means: if the rendered Kei hooks are not trusted
  (`kei harness sync` prints a warning and Codex's `/hooks` approves them),
  the harness produces no hook records at all; it never produces records with
  the wrong parentage. This is a reporting-coverage gap, not a spawned-gap.
- Source: `codex exec --help` output (hook-trust flag), the `hooks` feature
  row in `codex features list` (`hooks stable true`), and the live command
  output above.

### Cursor — passes its environment (live), but unsupported as a harness

Command: `~/.cursor/hooks.json` temporarily pointed at a wrapper script
dumping `/usr/bin/env`; `cursor-agent -p --trust` ran one shell tool call with
the three `KEI_PARENT_*` variables set. The dump contained all three variables
verbatim. Checked 2026-12-24 on cursor-agent 2026.10.22 (`cursor-agent
--version`). The original `hooks.json` was restored right after the run.

- Hook surface: `hooks.json` in `~/.cursor` with `{"version": 1, "hooks":
  {"preToolUse": [...], "beforeShellExecution": [...], ...}}`, command-type
  entries — the shape kei-cli renders (`internal/harness/cursor.go` in
  HaikeiLabs/kei-cli). The stdin shape pinned by
  `internal/hooks/testdata/hooks/cursor/pre-tool-use.json` follows the
  existing `cursor.json` fixture (tool name `Shell`, phase `pre`).
- Two operational notes from the same check:
  - Cursor runs hook commands without a shell: a `command` string containing
    shell metacharacters is not interpreted (an escaped-redirection command
    produced nothing; a plain script path worked). The rendered Kei command
    `kei-proxy hook cursor` needs no shell, so this does not affect Kei.
  - The environment passing is therefore confirmed for the command-hook
    surface as configured today.
- Gap — support, not environment: an owner decision (2026-12-15, recorded in
  the internal wiki) withdrew Kei's Cursor support: the kei-cli Cursor sync
  renders only single-token command prefixes and writes nothing when an org
  policy is multi-word, and the hook is report-only with known ask/deny issues
  in some Cursor versions. Until that changes, no Cursor harness is rendered,
  so the confirmed environment passing has no live Kei path. If Cursor support
  returns, spawned stamping works unchanged on today's evidence.
- Source: the live command output above and the `~/.cursor/hooks.json` file on
  this machine; the owner decision is internal.

### OpenCode — passes its environment (live)

Command: the production `kei-audit.js` plugin (extracted verbatim from
kei-cli's embedded source) placed in the project's `.opencode/plugins/`
directory, with a shim `kei-proxy` first on `PATH` that dumps `/usr/bin/env`;
`opencode run` executed one shell tool call with the three `KEI_PARENT_*`
variables set. The shim saw all three variables verbatim. Checked 2026-12-24
on opencode 2.4.5 (`opencode --version`).

- Hook surface: the plugin runs inside opencode's process (opencode's plugin
  hooks: `tool.execute.before`, `tool.execute.after`, `permission.ask`,
  `permission.replied`, and session events) and forwards each payload to
  `kei-proxy hook opencode` over stdin.
- Why the environment reaches the hook: the plugin spawns the hook with Node's
  `child_process.spawn('kei-proxy', ['hook', 'opencode'], {stdio: [...]})` and
  passes no `env` option, so the child inherits opencode's full environment
  (source: the embedded plugin source in `internal/harness/opencode.go` of
  HaikeiLabs/kei-cli; the spawn call is quoted verbatim above). The fixtures
  under `internal/hooks/testdata/hooks/opencode/` pin the envelope shape.
- Gap — inherited by construction, not by contract: the guarantee lives in the
  plugin's spawn call. A user (or a future plugin version) that spawns the
  hook with an explicit environment would drop the parent variables, and
  opencode itself could change plugin process semantics. The fixture test in
  this repo pins the hook side only. Also note opencode loads project plugins
  from `.opencode/plugins/` and global plugins from the config directory's
  `plugins/` folder; during this check a config pointed at via
  `OPENCODE_CONFIG` alone did not load the plugin from its parent directory,
  so the plugin must sit in one of the loaded locations.
- Source: the live command output above and the plugin source in kei-cli.

## What this page does not claim

- The live checks were single runs of each harness on one machine on
  2026-12-24, against the versions listed. Harness releases can change
  process spawning; re-run the same recipe after a harness upgrade before
  relying on a row.
- The checks prove the environment reaches the hook process. They say nothing
  about policy decisions: hook records are report-only everywhere, and the
  parent variables are audit metadata that never affects a decision (the
  spawned-harness design's trust section).
- Pi is covered by the Pi-side work (the Pi extension reads the variables at
  load and passes them to `kei-proxy hook pi`); it is not re-checked here.
