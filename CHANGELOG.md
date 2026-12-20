# Changelog

## proxy-v0.22.2

### Fixed: the command on Claude Code deny records

When a Claude Code settings rule denies a shell call, the deny record now
names the executable and working directory in `resources_touched`, as the
call's first record does. Before, the deny record left them empty.

### Fixed: credential release failures report their cause

Unknown credential release failures no longer report that the account is not
connected. Owner sessions without linked credentials explain how to enable
owner connections or link an identity.

### Added: allowlist contract for first-party diagnostics

First-party diagnostics now ships only the resource and record attribute keys and event names listed in docs/contracts/diagnostics_allowlist.json. Anything else — including identity-shaped attribute keys and email-shaped values — is dropped before send; a record whose event name is not allowlisted is dropped whole and counted as `not_allowlisted` in the local telemetry status.

### Added: local opt-out for first-party diagnostics

First-party eligibility now comes from the daemon's cached control-plane policy. Set `KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true` to unconditionally disable first-party diagnostics for a runtime process, even when admin settings enable it.

### Security: a deny on an agent's group now denies that agent

Policy bundles may carry the optional `agent_group_memberships` field, the
effective groups of each agent assigned to the installation. A deny policy
whose source is `group:<name>` now also denies a call made by an agent in that
group, on every local path: harness tools, connector plans, unregistered tools,
Pi paths, shell commands and MCP tools. An agent's groups never satisfy a
permit. Bundles without the field decide exactly as before. Requires
kei-connector-contracts v0.24.0.

### Security: environment assignments are not recorded as the executable

Environment assignments before a shell command could be recorded as the
command's executable in harness tool records. They are now skipped, and no
part of an assignment is recorded. When the executable cannot be told apart
from an assignment's value, it is left out of the record.

### Fixed: report OpenCode tool completion outcomes

OpenCode V2 diagnostic logs now distinguish successful tool completions from execution errors using only the hook's bounded status. Older callbacks without that status remain `unknown`.

### Added: Pi first-party diagnostics relay

The first-party daemon socket now accepts Pi tool-completion outcomes only: bounded tool name and observed success, error, or unknown outcome. Pi error outcomes use a fixed execution-failed code. Eligibility, freshness, and the unconditional local opt-out remain enforced by the daemon.

### Fixed: reconnect errors explain why a connection needs attention

Known credential reconnect failures now include a safe explanation and the
command to reconnect, while retaining their existing error codes.

### Added: session responses list the socket features the runtime accepts

`PUT /v1/session` and `GET /v1/session` now return `features`. `trace_v1`
means `POST /v1/authorize` and `POST /v1/credentials:release` accept the
optional `trace` object, so an SDK can leave it out for an older runtime, which
refuses the request with `400`. Clients that don't read the field are
unaffected.

### Fixed: Agentware run IDs are accepted on the socket

`POST /v1/authorize` and `POST /v1/credentials:release` accept the optional
`trace` object that newer Agentware SDKs send (`agent_run_id`,
`parent_agent_run_id`, `linkage`). Before, the runtime answered `400` and the
SDK denied the call. The audit record now carries the SDK's run and its parent
with `linkage` `sdk`, in the daemon's trace session, so delegated runs form a
tree. A malformed `trace` is refused with a `400` that names the field; requests
without `trace` work as before.

### Added: trace session IDs on audit records

`kei-proxy serve` now keeps a trace session map in `<state>/sessions.json`
(mode 0600) and stamps decision and harness tool records with a `trace`
object (trace session ID and root agent run ID, UUIDv7) and a hashed
`session_ref`, so a conversation's records can be joined across resumes and
restarts. Entries expire after `KEI_SESSION_MAP_TTL` without use (default
`720h`). The fields are sent only to a catalog that advertises
`trace_ref_v1`; older catalogs get the same records as before. The raw
`KEI_SESSION_ID` token is never written to the map or sent.

### Fixed: trace IDs on Claude Code records and on heartbeat-only installs

`kei-proxy runtime heartbeat` now stamps `trace`, `session_ref` and the
outcome fields on the audit records it ships, as `kei-proxy serve` does, and
keeps the trace session map in `sessions.json` in its own state directory.
Before, harness hook records shipped by the heartbeat service had none of
these. Both commands also ask the catalog for its contract features on each
heartbeat; before, the first heartbeat cleared them and turned stamping off.

## Earlier changes

### Changed: shell syntax hints name the construct and one allowed rewrite

The static `hint` on an `unsupported_shell_syntax` answer now names the
construct by its own token and gives one rewrite Kei accepts: a glob points to
an explicit file list or `rg -g`, `~` to an absolute path, unquoted `( )` to a
quoted argument or `git commit -F FILE`, and an unclosed quote to closing it
(with `rg -e A -e B` for alternation). The hints no longer say "Reformulate
only if you can preserve its meaning", which made weaker models deliberate
instead of rewriting. Reason codes, `syntax_code` values and decisions are
unchanged, and the hint still carries no command text, snippet or offset
(HAI-1466).

### Changed: unparseable shell lines are unmatched unless a denied command appears

A shell line the parser cannot read (a substitution, glob, `~`, an unsupported
redirect, a newline inside quotes, and the rest of `unsupported_shell_syntax`)
is now **unmatched** instead of denied. No policy can allow a line Kei cannot
read, so the harness's own default applies. The answer keeps
`reason_code: unsupported_shell_syntax` and its `syntax_code`, and the audit
record says `decision: unmatched` with a `policy_reason` saying the line could
not be parsed. The Pi adapter does not defer this reason code, so Pi keeps
blocking these lines.

It stays **denied** when a deny target of the effective policy appears anywhere
in the raw line, for example `echo $(rm -rf /tmp/x)` against a `shell:rm -rf`
deny. The reason names the policy and its target. The check finds commands
written literally, including inside substitutions, backticks and subshells,
after quote or backslash splitting (`"r"m`, `r\m`), and by path (`/bin/rm`). It
cannot see commands built at run time, such as variables, `eval` or encoded
text.

Lines the parser reads are unchanged: split into stages, decided with
deny > unmatched > allow.

### Changed: backslashes inside double quotes

A backslash inside double quotes is no longer denied as `malformed_quoting`.
As in the shell, it escapes only `$`, a backtick, `"` and another backslash.
Before any other character it stays literal, so a regex such as
`grep "a\|b"` is checked with the argument `a\|b`. An escaped `$` or backtick
is literal text, not an expansion. A backslash before a newline inside double
quotes stays denied. Unquoted globs, `~` and expansions stay denied, and glob
characters inside quotes stay literal, as before.

### Fixed: denied Claude Code calls keep their encrypted arguments

When your organization has an active audit encryption key, the audit record of
a Claude Code call that was denied, or asked and never run, now carries the
call's encrypted arguments. Before, only the earlier `pre` record had them, so
the deny itself could not be decrypted. `kei-proxy hook` keeps the ciphertext in
its owner-only state file until the call is decided. Plaintext arguments are
never stored.

### Changed: shell denies name the failing stage and construct

A shell deny's reason, which the audit record keeps as `policy_reason`, now
starts with the stage that decided it, and with the refused construct for
unsupported syntax. Examples:

- `shell stage 2: unsupported_glob; use one command, or commands joined with ...`
- `shell stage 2: policy denied`

Before, a refused line carried only the generic message, so the console could
not say which part of a joined command failed or why. The stage is a number
and the construct is a fixed code: no command text is added. `pdp.Decision`
gains `ShellStage`, and `shellpolicy` gains `ParseWithStage` and
`EvaluateWithStage`. The generic message now lists newlines as a separator.

### Changed: newlines and trailing comments in shell commands

The shell parser now accepts two shapes that agents write often. Before, both
were denied as `unsupported_shell_syntax`.

- An unquoted newline separates commands like `;`. Each line is checked as its
  own stage. Blank lines are ignored, and a newline after `&&`, `||`, `;` or
  `|` continues the line.
- A `#` that starts an unquoted word begins a comment to the end of the line,
  as in the shell. Nothing after it runs, so it is dropped before the check.

Everything else stays denied: a newline inside quotes, tabs, carriage
returns, a backslash before a newline, a `#` inside a word (`a#b`), a line
holding only a redirect, and every construct denied before.

### Added: shell commands are audited, encrypted to your own key

When your organization has an active audit encryption key (`kei audit keys
create`), `kei-proxy serve` now records the command of a shell authorization
request. The command is encrypted with age to your public keys before it is
written, so only the holder of a matching private key can read it. Kei cannot.
Permits, denies, and unmatched requests are all covered.

**This changes what leaves the host.** Before, the command was never recorded in
any form. Without an active key nothing changes: the record carries the digest
only, and the command is never stored in plaintext.

### Fixed: `subject_source` now reaches Kei

`collector` and `serve` dropped `subject_source` before sending decision
records, so Kei recorded how every user was identified as unknown. They now send
it. Records sent before the upgrade are not corrected.

A self-hosted control plane must accept the field (kei-policy-catalog migration
217) before you upgrade. An older one rejects every decision record that carries
it, and the collector drops rejected records.

### Added: decision records say how their user was identified

`collector` and `serve` now send `subject_source` with decision records. It
names how the record's `invoking_subject` was bound:

- `cli`: a session opened with a verified `kei login`.
- `linked_identity`: a linked identity, such as an Open WebUI user.
- `installation_owner`: the installation owner, for calls made without their
  own sign-in.
- `service_principal`: a service principal.
- `unauthenticated`: no user.

Kei counts only `cli` and `linked_identity` users as people using an agent. A
self-hosted control plane must accept the field (kei-policy-catalog migration
217) before you upgrade, or it rejects these records.

### Fixed: audit records of credentials released to a tool

`collector` and `serve` now send `connector_id` and `connector_capability` with
decision records that name a connector. Since 0.13.0 the control plane did not
store the record of a credential released to a named tool, because the record
arrived without its connector. Records skipped before the upgrade are not sent
again. A self-hosted control plane must accept both fields before you upgrade.

### Fixed: the installation owner's groups apply to registered tools

An agent that uses the runtime without its own sign-in, such as Pi, acts as the
installation owner: the person who created the runtime's current credential. Its
calls to registered tools now use the Kei groups that person is a member of.

- A group policy applies only if the owner is a member of that group.
- This covers `harness_executor` and `connector_binding` tools. Other sessions
  are unchanged.

**Group policies, both permits and denies, now apply to these calls:** review
the policies of the owner's groups when you upgrade.

### Fixed: credential release for a user's own Gmail, Drive, GitHub or Linear connection

`POST /v1/credentials:release` with a `tool` now releases the session user's own
connection for a `per_user` OAuth connector of a built-in provider. It used to
deny with `credential_not_connected`. The permit must still name the connector.
A token that is about to expire is fetched again first, and an expired token is
never released. `issuer` and `resource` are empty in this response. MCP and
`shared` connectors are unchanged.

### Added: OpenShell placeholder for the runtime token

`KEI_RUNTIME_TOKEN_SOURCE=openshell` accepts an OpenShell provider placeholder
in `KEI_RUNTIME_TOKEN` and refuses a real token, so the token stays outside the
sandbox. In this mode the Unix socket serves only its owner's uid, with the
existing tokenless routes; token-only routes answer `401` and `kei-proxy run`
is refused. Requests that carry the placeholder never follow a redirect. Unset
is unchanged; any other value is refused. See
[docs/openshell.md](docs/openshell.md), which also lists every Kei endpoint
kei-proxy calls.

### Removed: the local connector reference index

Credential sync best-effort removes any leftover `connector-credentials.json`
file from the runtime state directory. Heartbeats no longer report connector
activations.

### Changed: connector secret locations come from the catalog

The serve daemon loads connector secret locations at session start and refreshes
its in-memory snapshot during the session. Multiple processes sharing an
installation can use a delivered connector once one has synced it. If the
catalog is unreachable before the first snapshot, the connector is unavailable;
a later failed refresh retains the previous snapshot and cached credentials.
Credential sync validates external references using the catalog connector-credential-locations route.

### Changed: model credentials by reference; the key in listings is deprecated (ADR-051)

`GET /v1/model-config` and `kei-proxy model profile` now return an
`api_key` profile's `secret_ref` (where its key is stored) and
`credential_source` (`delivered` or `reference`). A harness reads the key
from the customer's credential store with its own identity. For one minor
release they still return the key (`credential`, `api_key`) with
`deprecations: ["model_credential_in_listing"]`, a warning log and a
decision audit record (`reason_code` `model_credential_in_listing_deprecated`);
`KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false` drops the key now. The next
minor release removes it. `--metadata-only` now prints `secret_ref` (still
never the key). A failed key read on `/v1/model-config` answers `200` with
`secret_ref` and `credential_error: credential_unavailable` instead of `500`.
`auth_type` `none` is unchanged.

### Added: key file for the credential-sync private key

`KEI_CREDENTIAL_SYNC_PRIVATE_KEY_FILE` names a file that holds the base64
X25519 private key for credential sync. The file must be a regular file with
owner-only permissions (`0400` or `0600`); `runtime bootstrap`, `runtime
heartbeat` and `credential sync` refuse any wider permissions with an error
that names the variable, so the key cannot sit in a group- or world-readable
path. The file wins when the environment variable is also set, and every use
of `KEI_CREDENTIAL_SYNC_PRIVATE_KEY` logs a deprecation warning; the key value
is never printed or logged. Provision the key as a 0400 file owned by a user
the harness does not run as, instead of exporting it in the environment where
every same-user process can read it.

### Fixed: `credential sync` exits non-zero when the secret store cannot be reached

`kei-proxy credential sync` used to exit 0 even when the configured
`KEI_SECRETS_BACKEND` store could not be reached: an external credential ref
that could not be checked reported `backend_error` in the JSON output, and a
claimed delivery whose backend write failed reported `backend_write_error`,
while the command itself still succeeded. Both now exit 1 and print a stderr
message naming the backend kind that could not be reached or written (never a
reference or a value). The JSON output is unchanged, and other unresolved
external-ref reasons (`not_found`, `permission_denied`, `no_backend`,
`unqualified_name`), a catalog that cannot be listed, and usage errors keep
their previous exit behavior.

### Added: bind the selected agent to a named socket session

`PUT /v1/session` accepts an optional host-selected `agent_id`, validates it
against the authenticated installation assignment set, returns the resolved
agent ID, and pins it to the session. Authorization, connector plans, credential
release, and their audit attribution use that session-bound agent; per-call
agent fields cannot switch it. Omitting the selector retains the runtime default.

### Added: resolved agent/profile identity in `/v1/model-config`

The credential-bearing local model config now includes the selected profile's
`agent_id`, `profile_id`, and `is_default` fields alongside the existing model,
endpoint, and credential. The runtime API remains responsible for validating
that the selected agent and profile are assigned to the installation.

### Added: connector `connection` and `base_url` in `GET /v1/agent-config`

kei-connector-contracts v0.18.0 → v0.21.1. The v2 bundle connector descriptor
may carry the installation's contract `connection` and resolved `base_url`;
the embedded closed v2 schema accepts both (snake_case name; https URL with no
userinfo, query or fragment), so a catalog projecting them no longer makes
the bundle invalid. `/v1/agent-config` passes them through and omits them
when absent; the descriptor `base_url` wins over a Grafana or `http_api`
origin.

### Added: `GET /v1/agent-config` on the Unix socket

Returns the trusted agent's model profile (no API key) and its bound
connectors with their connector_binding tools (operation ids, binding
version, resource template, non-secret origin), from the verified bundle and
a refresher-held model metadata snapshot. No provider or control-plane call
on the request; never credential fields; 503 when the bundle or identity is
unavailable. `GET /v1/model-config` is unchanged.

### Changed: credential release derives the connector for a bound tool

`POST /v1/credentials:release` no longer requires `connector{connector_id,
capability}` for a registered `connector_binding` tool sent with `tool_args`:
the daemon takes the connector from the tool's verified binding and the
capability from the plan operation for the requested resource. A caller that
still names the connector must name the bound one (`tool_not_registered`
otherwise). Untooled releases still require `connector{...}`.

### Added: v4 tool-manifest registration

kei-proxy accepts strictly validated `kei.tool-manifest/v4` manifests during
runtime bootstrap and `POST /v1/tools:register`. V4 connector routes require a
valid operation plan; v4 `sync_mode: merge` is preserved. Runtime sync
negotiates the v4 media type and requires explicit catalog acknowledgment.
V3 callers keep their existing replace behavior and must omit v4-only fields.
Registration remains metadata-only and grants no policy access.

### Fixed: keep authorization subject stable during session end

Each decision now evaluates and audits the same live-session subject snapshot.
A concurrent owner-session refresh can no longer turn a successful liveness
check followed by a second lookup into a false `subject_unlinked` denial.

### Changed: agent-connector bindings no longer gate authorization (HAI-623)

kei-proxy no longer denies a connector call with `agent_not_bound_to_connector`
before policy runs. `agent_connector_bindings` in the bundle is wiring only;
a call is allowed or denied by the bundle's rules and live access grants. An
agent with no grant for the connector now gets the policy deny
(`no_matching_policy` or `no_grant_matched`). The reason code and its deny
hint are removed.

### Added: agent-specific model profile selection

`kei-proxy model profile` accepts `--agent-id <uuid>` and uses `--profile-id`
to select any active profile assigned to that agent (or the installation's
default agent). `kei-proxy model profiles` lists active assignments without
credentials. `model invoke` accepts `agent_id` and `profile_id` in its request
JSON. Serve exposes `GET /v1/model-profiles` (safe metadata only), and both
`/v1/model-config` and `/v1/models` accept those selectors as query parameters.
Profile selection remains scoped to assignments authorized by the runtime API,
and secret-store credential lookup is unchanged. The serve daemon has no
`POST /v1/chat/completions` route; model invocation remains `model invoke`.

### Previous release behavior: tool manifest v3 only (HAI-875)

Proxy v0.7.2 accepted `kei.tool-manifest/v3` only and rejected v1, v2, and v4. This release adds negotiated v4 support; v1 and v2 remain rejected. Agentware 0.12.0 continues to post v3.

### Added: live access grants in the v2 policy bundle (HAI-617)

A v2 policy bundle may carry a top-level `access_grants` array: the
workspace's live JIT access grants (ADR-038 §2). Each entry names the
principal the grant is for, the typed target it opens and when it ends.

The runtime decides a governed call as before: a rule that matches decides
it, and a matching deny always wins. Where no rule covers the call, a live
access grant opens it; a grant that has ended denies with
`access_grant_expired`, and a bundle whose grants cover nothing denies with
`no_grant_matched`. The groups a decision matches on are the ones the
verified bundle holds for that user, never the ones a session claims.

The v2 contract schema accepts the field from this release on. The catalog
projects the grants (kei-policy-catalog#363) and the shared policy package
decides them (kei-connector-contracts#38).

### Fixed

- `collector` sends decision audit batches to the canonical
  `/api/v1/runtime/audit:flush` route. Catalog skipped records count as
  acknowledged; count mismatches fail the batch for retry (HAI-436).

### Removed: in-cluster relay credential modes (GW Phase 5, ADR-033)

`ABAC_URL`, `ABAC_API_SECRET` and `OIDC_BRIDGE_SECRET` are no longer read; set
`KEI_RUNTIME_CONTROL_PLANE_URL` + `KEI_RUNTIME_TOKEN`.

East-west `X-KEI-API-Key` authentication stays inside the Kei cluster. A
runtime, in-cluster or external, authenticates only with its installation
credential through the gateway. `OIDC_BRIDGE_URL` is no longer read either.

Removed environment variables:

| Variable | Replacement |
| --- | --- |
| `ABAC_URL` | `KEI_RUNTIME_CONTROL_PLANE_URL` |
| `ABAC_API_SECRET` | `KEI_RUNTIME_TOKEN` (no service secret on the runtime) |
| `OIDC_BRIDGE_SECRET`, `OIDC_BRIDGE_URL` | none on the runtime: the catalog fetches OAuth tokens (see below) |

Removed commands and flags:

| Removed | Replacement |
| --- | --- |
| `kei-proxy init --member/--agent` (needed `ABAC_API_SECRET`) | Kei console or Kei API. This is platform provisioning, not runtime work |
| `kei-proxy org --list/--add/--remove/--update` | Kei console or Kei API (org admin) |
| `collector --abac-url` | `collector --control-plane-url` (defaults to `KEI_RUNTIME_CONTROL_PLANE_URL`) |
| `connector invoke --abac-url` | removed; no alias |
| `--abac-url` on the unwired `roles` / `role-request` code | deleted (was not reachable from the CLI) |

Behaviour changes:

- `collector` requires `KEI_RUNTIME_TOKEN`. The non-runtime
  `POST /api/v1/audit/flush` + `X-KEI-API-Key` path is gone. Every flush goes to
  `/api/v1/runtime/audit:flush` with the installation credential. Decision
  audit batches advance when the catalog's upserted and skipped counts add up
  to the received count; skipped records are logged.
- `authorize` no longer fetches OAuth tokens from the OIDC bridge relay
  (`OIDC_BRIDGE_URL` + `OIDC_BRIDGE_SECRET`). A tool service's credential
  comes only from its credential binding
  (`/api/v1/runtime/credential-bindings/...`). For OAuth connectors, use
  `kei-proxy connector invoke`: the catalog fetches the token per call
  (ADR-020, `docs/connector-execution-contract.md`).
- `authorize` and `serve` always resolve subjects at
  `KEI_RUNTIME_CONTROL_PLANE_URL` (`/api/v1/runtime/subject-attributes:resolve`).
  A leftover `ABAC_URL` is ignored.
- `kei-proxy run` (legacy credential release) authorizes through
  `KEI_RUNTIME_CONTROL_PLANE_URL`'s `/api/v1/data-connectors/invoke`. It used to
  post to `ABAC_URL`, which defaulted to `http://localhost:8080` even for
  runtime-token deployments.
- `kei-proxy model invoke` selects the profile from
  `/api/v1/runtime/model-profiles/assigned` (the installation's default-agent
  assignment). It no longer uses the internal `harness-identity` lookup.
- The connector invoke client never sends `X-KEI-API-Key`.

Before upgrading, remove `ABAC_URL`, `ABAC_API_SECRET`, `OIDC_BRIDGE_URL` and
`OIDC_BRIDGE_SECRET` from runtime deployments. Make sure each runtime,
including a standalone `collector`, has `KEI_RUNTIME_TOKEN` and
`KEI_RUNTIME_CONTROL_PLANE_URL`.

### Changed: tool registrations reach the catalog as v4

kei-proxy now sends every tool registration to the catalog as
`kei.tool-manifest/v4`. A v3 manifest from an older harness is upgraded before
it is sent and logged as deprecated. A v3 tool with a `connector_binding` route
cannot be upgraded, because v4 requires a plan that v3 does not carry: such a
registration is refused with a client error, and the tool must be registered
with `kei.tool-manifest/v4` and a plan. The `kei-proxy harness tools sync`
discovery manifest is v4 as well.
