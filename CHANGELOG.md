# Changelog

## proxy-v0.26.2

### Fixed: allow spawned process spans in the default session

Pi can use the owner-only process-span routes without a named runtime session.
The runtime still binds each short-lived handle to the exact session value,
validates the active parent, and consumes the handle once.

## proxy-v0.26.1

### Fixed: link spawned harness spans without passing the runtime token

`kei-proxy spawn` now uses the owner-only Unix socket for process-span context
without requiring or sending the runtime token. Active-parent validation and
one-use handles remain in place; the routes are not available over TCP.

## proxy-v0.26.0

### Fixed: an answer about an SDK session no longer moves a harness session

When an SDK session and a harness session shared one `KEI_SESSION_ID`, the
control plane's answer to an SDK decision could also change the harness
session's trace session ID. If the harness session's own first record then had
to be sent again, it was filed under another harness session. A harness session
now changes its trace session ID and runs only on answers to its own records.

### Fixed: two harness sessions with one token keep separate traces

When an SDK program runs before the first harness session with the same
`KEI_SESSION_ID`, that harness session takes over the SDK session's trace
session ID, so both show as one trace. It now does so only if this kei-proxy
made the ID itself. An ID that came from Kei can belong to another harness
session, and the two could end up in one trace.

`sessions.json` has a new field, `minted_here`, for this. The file version
stays 1, and earlier releases can read the file. SDK sessions saved by an
earlier release do not have the field: a harness session that starts after the
upgrade with one of their tokens gets its own trace.

After each write of `sessions.json`, kei-proxy now also syncs the directory to
disk. Before, a power cut could bring the earlier file back.

### Changed: the Dockerfile takes its base images from public.ecr.aws

The Dockerfile now takes the same `golang` and `alpine` images from
`public.ecr.aws/docker/library` instead of Docker Hub. If you build the image
yourself, the build must be able to reach `public.ecr.aws`.

### Fixed: the command on Claude Code deny records

When a Claude Code settings rule denies a shell call, the deny record now
names the executable and working directory in `resources_touched`, as the
call's first record does. Before, the deny record left them empty.

### Fixed: policy decisions take less time

kei-proxy compiled its built-in policy bundle schema again on every check of
the bundle, several times per decision. It now compiles the schema once per
process. In our measurements a decision took 6 ms instead of 23 ms with a very
small bundle, and 25 ms instead of 43 ms with one of 66 KB. Every decision
still validates the whole bundle, and the answers are the same.

### Fixed: credential release failures report their cause

Unknown credential release failures no longer report that the account is not
connected. Owner sessions without linked credentials explain how to enable
owner connections or link an identity.

### Fixed: optional diagnostic logs are no longer lost at shutdown

If kei-proxy stopped while it was sending diagnostic logs to your own OTLP
collector, or waiting to send them again, those logs were lost. The export under
way now finishes within the same shutdown limit as before. Audit records were
never affected.

### Added: allowlist contract for first-party diagnostics

First-party diagnostics now ships only the resource and record attribute keys and event names listed in docs/contracts/diagnostics_allowlist.json. Anything else — including identity-shaped attribute keys and email-shaped values — is dropped before send; a record whose event name is not allowlisted is dropped whole and counted as `not_allowlisted` in the local telemetry status.

### Added: bounded policy-decision records through first-party diagnostics

The runtime now ships one bounded decision record per authorize call through first-party diagnostics: `<harness>.policy_decision` (permit/deny/unmapped to permit, deny or unmatched, mirroring the audit decision exactly) and, when a policy check cannot complete, `<harness>.policy_check_error` (error.category authorization_runtime, error.code local_policy_check_failed). The event names join docs/contracts/diagnostics_allowlist.json along with event.phase and the policy.* keys; reason_code, deny_source and syntax_code ship only when they are in the shared diagnostics vocabulary — runtime-only codes are omitted, never translated, and the decision still ships. The harness name comes from the caller's harness metadata (or the MCP framework field); connector-class decisions audit as connector:<id>/<capability>, which is outside the bounded tool-name shape, so those records ship without kei.tool.name. Hooks never send decisions: only the daemon does.

### Added: runtime lifecycle events through first-party diagnostics

The runtime ships three bounded lifecycle events about its own health through first-party diagnostics: heartbeat_failed once per OK-to-failed transition of the heartbeat loop, bundle_stale once per non-stale-to-stale transition of the policy store, and transcript_capture_drops with one non-negative kei.transcript.dropped_count for when transcript capture lands (forward-looking; transcript capture does not exist yet, and the record shape is fixed now so the capture work cannot invent another). All three are INFO records whose body is the bare event name; the event names and the count key join docs/contracts/diagnostics_allowlist.json. Transition-only emission keeps a long outage from flooding the 64-entry queue; the audit lane keeps per-beat and per-poll detail.

### Added: local opt-out for first-party diagnostics

First-party eligibility now comes from the daemon's cached control-plane policy. Set `KEI_DIAGNOSTICS_FIRST_PARTY_DISABLED=true` to unconditionally disable first-party diagnostics for a runtime process, even when admin settings enable it.

### Added: daemon-resolved trace IDs on first-party tool outcomes

Tool outcomes sent through first-party diagnostics now carry the trace IDs the runtime has already resolved for the hook's session — `kei.trace_session.id`, `kei.agent_run.id` and (when a parent run is known) `kei.agent_run.parent_id` — added to docs/contracts/diagnostics_allowlist.json and gated like every other key. The hook never supplies trace IDs: it presents the session reference it was launched with, and the runtime resolves them read-only from its trace session map (a session the resolver has not stamped sends no trace attributes and nothing is minted). Delivery status now counts accepted, failed and encode-error records per shipped record instead of per pre-gate batch.

### Changed: numbers in tool arguments are kept exactly

Harness hooks digest and encrypt tool arguments with their numbers as the agent
sent them. Before, a number that does not fit a 64-bit float, such as a large
ID, was rounded first. Arguments with a number like `1e309` are now recorded
in full.

`args_digest` stays the same for ordinary arguments: text, whole numbers up to
2^53 and decimals with up to 15 digits. It changes for arguments with larger or longer
numbers that were rounded, a negative zero, or text that is not valid Unicode.
Records of such a call from before and after the upgrade have different digests,
so they no longer match each other. Stored records do not change.

### Fixed: a runtime without a valid policy bundle asks for one sooner

A runtime that has no policy bundle yet, or only an expired one, denies every
call. When its bundle request got a 429, 502, 503 or 504, it waited a whole
poll interval, about a minute, before it asked again. It now asks again after
about 2 seconds, then 4, 8, 16 and 32, and waits at least as long as the
answer's `Retry-After` says, up to 5 minutes. The waits are random, so runtimes
that start together do not all come back at once. A runtime with a valid
bundle, also a stale one, behaves as before.

### Security: a deny on an agent's group now denies that agent

Policy bundles may carry the optional `agent_group_memberships` field, the
effective groups of each agent assigned to the installation. A deny policy
whose source is `group:<name>` now also denies a call made by an agent in that
group, on every local path: harness tools, connector plans, unregistered tools,
Pi paths, shell commands and MCP tools. An agent's groups never satisfy a
permit. Bundles without the field decide exactly as before. Requires
kei-connector-contracts v0.24.0.

### Added: local Pi run-span delivery status

`kei-proxy telemetry` now shows content-free Pi lifecycle pairing and span export counters, the latest bounded result, and HTTP status so operators can distinguish missing signals from exporter failures. No run IDs, payloads, tokens, or raw errors are exposed.

### Fixed: a harness session keeps its token and trace ID beside an SDK session

When an SDK session and a harness session shared one `KEI_SESSION_ID`, the
harness session could lose the token to the next harness session started from
the same shell, and get a new trace session ID after `kei-proxy` restarted.
It now keeps both. An existing `sessions.json` still loads and needs no
change; a session already affected may be stamped one new trace ID after the
upgrade, until the catalog answers with the one it kept.

### Security: environment assignments are not recorded as the executable

Environment assignments before a shell command could be recorded as the
command's executable in harness tool records. They are now skipped, and no
part of an assignment is recorded. When the executable cannot be told apart
from an assignment's value, it is left out of the record.

### Fixed: harness hooks handle large and unreadable input

Harness hooks read their input as a stream, with bounded memory. If the
arguments are over 4 MiB or cannot be read in full, the audit record has the
harness, the phase, the tool (or `unknown`) and a digest of the raw bytes, but
no encrypted arguments.

`args_status` says why a record's arguments are incomplete: `input_unreadable`,
`input_too_large` or `ciphertext_too_large`. It is sent to a control plane that
advertises `args_status_v1`. Any other one gets the record without it.

Names and IDs that the control plane cannot store are changed before a record is
sent. They keep their start and end in `[changed:<hash>]`, and so does a name
that already ends like that.

When Claude Code's session ends, an open call is recorded as `unknown` instead
of `deny` if an event came in that may have said how the call ended, or if the
call's own input did not say which call it is.

A hook stops reading after 1.5 seconds, also when the harness stops writing
without closing the input, and records what it has read.

### Fixed: calls work again seconds after a start without the control plane

When `kei-proxy serve` started while the control plane did not answer, it
denied tool calls with `agent_not_assigned` and asked again only at the next
poll, about a minute later. It now asks again after 2, 4, 8, 16 and 32 seconds,
and then at the normal interval. Until the first answer, calls are still denied.

### Fixed: records after a restart keep their session

After a restart of `kei-proxy serve`, audit records could be sent without their
session while the control plane refused identity requests and heartbeats, for
example with 429. The identity read from the stored policy bundle had cleared
the contract features the control plane had already named. Only an answer of the
control plane changes them now, also when a bundle moves to another workspace.

### Fixed: audit records of a newer release are kept

After a rollback, the audit queue can hold records with an `event_class` that the
running release does not know. The collector now keeps them in `<queue>.unsent`
with the reason `unknown_class`, instead of only logging their number, and
`collector --drain` reports them.

### Fixed: large batches of audit records are sent in several requests

Harness tool and `kei-proxy run` records are now sent in requests that stay
within the control plane's limits. Records that are malformed or too large do
not hold up the others: they stay on disk in `<queue>.unsent`. A warning gives
the reason, the number of records and the file's size, and nothing deletes the
file automatically. If the control plane refuses a whole request, the queue
waits and is retried, as before. See "Records that cannot be sent" in
`docs/architecture.md`.

### Fixed: a decision record that is too large for a request stays on disk

A decision record over the control plane's limit of 1 MiB for a request is now
kept in `<queue>.unsent` with the reason `too_large`, as harness tool records
are. It is counted in `<queue>.state` and logged once, and the other records are
sent as before. See "Records that cannot be sent" in `docs/architecture.md`.

### Added: send the audit queue before a container goes away

`kei-proxy collector --drain` sends every audit queue and prints how many records
are left and why. It exits `0` if everything is sent, `1` if this run left
records or cannot tell, and `3` if only records set aside earlier remain. It
works while `serve` runs and after it stopped, and gives up after
`--drain-timeout` (20 seconds by default).

`KEI_AUDIT_FINAL_FLUSH_TIMEOUT` sets how long `serve` and `runtime heartbeat` try
to send the queue when they are stopped. The default stays 5 seconds, the
maximum is 5 minutes. See "Before a machine or container goes away" in
`docs/architecture.md`.

### Changed: the last send at shutdown tries again

If the control plane refused the last send, `serve` and `runtime heartbeat` gave
up at once. They now try again until the limit, so stopping can take up to 5
seconds when the control plane is not available.

### Fixed: a held queue lock no longer keeps kei-proxy from stopping

If another process held the audit queue's lock, `serve` could wait for it forever
when it was stopped. It now stops within its limit, and the records stay in the
queue.

### Fixed: the first audit records after a start keep their trace

`serve` could send records that waited in the queue before it knew that the
control plane takes trace references. Those records arrived without a trace.

### Added: kei-proxy can write and rotate its own log file

Set `KEI_LOG_FILE` to an absolute path, and `kei-proxy serve`,
`kei-proxy runtime heartbeat` and `kei-proxy collector --poll` log to that file
instead of stderr. They keep three files of at most 5 MiB. Give each process its
own path. If the file cannot be used, the process logs to stderr as before.

Without the setting nothing changes.

### Fixed: a failed model profile lookup is no longer reported as "no profile"

When the control plane could not be reached or answered with an error,
`GET /v1/model-config` answered `no_profile` and `GET /v1/models` answered
`404 model_not_assigned`, as if no model profile were assigned. Both now answer
`502 model_profiles_unavailable`, the error `GET /v1/model-profiles` already
gives, so a harness can try again. The answers for an agent without a profile
are unchanged.

### Fixed: report OpenCode tool completion outcomes

OpenCode V2 diagnostic logs now distinguish successful tool completions from execution errors using only the hook's bounded status. Older callbacks without that status remain `unknown`.

### Added: Pi first-party diagnostics relay

The first-party daemon socket now accepts Pi tool-completion outcomes only: bounded tool name and observed success, error, or unknown outcome. Pi error outcomes use a fixed execution-failed code. Eligibility, freshness, and the unconditional local opt-out remain enforced by the daemon.

### Fixed: the audit queue after a crash or on a full disk

- When a full queue makes room, the records it removes are counted first. After a
  crash the count can be too high, never too low.
- A segment number is never used twice, so the saved send position always belongs
  to the segment it was made for.
- A line that was cut short no longer affects the record after it. The collector
  keeps lines it cannot read in `<queue>.unsent`, with the reason `unreadable` or
  `malformed`, instead of only logging them. `collector --drain` reports them.
- Hook and credential records need their `event_class`, as lifecycle records
  already did. Every kei-proxy command sets it.
- A very large `KEI_PROXY_AUDIT_MAX_BYTES` works.

### Changed: `collector --drain` says when there is no queue

For a directory where nothing was recorded yet it prints `no queue here yet`
instead of `0 records left`. The exit code is still `0`.

### Fixed: queued audit records stay with their installation

When a state directory got the credential of another installation, audit
records still queued by the old one were sent under the new one. The old queue
is now moved to `<queue>.set-aside/`, kept, and never sent; one warning says
where it is and how many records it holds. Nothing is sent before the control
plane has confirmed the installation. A new key for the same installation
changes nothing.

### Fixed: reconnect errors explain why a connection needs attention

Known credential reconnect failures now include a safe explanation and the
command to reconnect, while retaining their existing error codes.

### Fixed: a refused `kei-proxy run` records its command

When a credential reference does not match `--connector`, the audit record now
names the program, as it does for every other run. Its arguments stay out of
the plain text.

### Added: report a session that is blocked on a connector login (proof of concept)

Set `KEI_SESSION_BLOCK_ALERTS=true` on `kei-proxy serve` to tell the control
plane when a session needs its user to connect, or reconnect, a connector they
sign in to themselves. The control plane can then alert that user. It is off by
default and needs a control plane with the `session-blocks` endpoint. Reports
are sent in the background, at most once every 15 minutes per user and
connector until the login works again, and never change a decision. They carry no command, argument or
token.

### Changed: the trace session map keeps 24 hours and at most 5,000 sessions

`sessions.json` now keeps a session for 24 hours after its last use instead of
30 days, and at most 5,000 sessions. Above that, the ones unused the longest
are dropped. The first start after the upgrade trims an existing file and logs
`runtime_session_map_trimmed` with counts.

A conversation you resume after more than a day gets a new trace session ID,
until Kei's first answer gives the old one back. With an older control plane
that sends no such answer, the conversation is split into two traces. No audit
record is lost.

To keep sessions longer, set `KEI_SESSION_MAP_TTL` on the kei-proxy service
before you upgrade, for example to `168h` for 7 days. The 5,000 limit still
applies. `docs/sessions.md` shows how to set it.

### Fixed: a harness spawned right after serve starts joins its parent

`GET /v1/session` returns the trace position an SDK hands to a harness it
spawns. A session that asked before the control plane had answered `kei-proxy
serve` got none, so the harness was filed under a trace session of its own. The
request now waits for that first answer, for at most 2 seconds. It does not wait
when the control plane is down.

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

### Changed: a refusal because the session is gone has its own span ID

When a call names a session that is gone (`session_not_found` or
`session_revalidation_required`), kei-proxy records the refusal under a new
span ID. The caller's `span_id` stays with the decision on the call itself,
also when the caller opens a new session and sends the call again. Such a call
shows as two records, the refusal and the decision, so counts of denied calls
include the refusal.

### Fixed: queued records of a spawned harness keep their parent when serve starts

When records of a harness that another agent run had started were already in
the audit queue as `kei-proxy serve` started, serve could send them before its
policy refresher knew the installation. They were then filed under a trace
session of their own instead of their parent's. Serve now takes the
installation from the same control plane answer that lets it send the queue, so
these records join their parent. A parent on another installation is still not
joined.

### Changed: old state files are cleaned up

`kei-proxy serve` and `kei-proxy runtime heartbeat` now clean the runtime state
directory at start and every hour. They remove temp files that a killed process
left more than an hour ago, and sign-in notice markers older than 24 hours.
Unsent audit records, lock files and unknown files are never removed.

`claude-decisions.json` no longer keeps finished tool calls. A call is dropped
once the records that close it are in the audit queue, so the file stays small
in long Claude Code sessions. No action is needed.

### Added: trace session IDs on audit records

`kei-proxy serve` now keeps a trace session map in `<state>/sessions.json`
(mode 0600) and stamps decision and harness tool records with a `trace`
object (trace session ID and root agent run ID, UUIDv7) and a hashed
`session_ref`, so a conversation's records can be joined across resumes and
restarts. Entries expire after `KEI_SESSION_MAP_TTL` without use (default
`24h`). The fields are sent only to a catalog that advertises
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
unchanged, and the hint still carries no command text, snippet or offset.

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

### Changed: model credentials by reference; the key in listings is deprecated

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

### Changed: agent-connector bindings no longer gate authorization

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

### Previous release behavior: tool manifest v3 only

Proxy v0.7.2 accepted `kei.tool-manifest/v3` only and rejected v1, v2, and v4. This release adds negotiated v4 support; v1 and v2 remain rejected. Agentware 0.12.0 continues to post v3.

### Added: live access grants in the v2 policy bundle

A v2 policy bundle may carry a top-level `access_grants` array: the
workspace's live JIT access grants. Each entry names the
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
  acknowledged; count mismatches fail the batch for retry.

### Removed: in-cluster relay credential modes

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
  (see `docs/connector-execution-contract.md`).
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
