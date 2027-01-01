# Why kei-proxy serves over a Unix socket

`kei-proxy serve` exposes its HTTP/1.1 API on a Unix domain socket. The default
path depends on the operating system: `/run/kei-proxy/runtime.sock` on Linux,
`$TMPDIR/kei-proxy/runtime.sock` on macOS (falls back to `os.TempDir()`).
Override with `KEI_RUNTIME_SOCKET_PATH`. The runtime creates the socket with
mode `0600`, refuses to replace an active socket or a regular file, replaces a
stale socket left behind by a crash, and removes the socket on graceful
shutdown. `kei-proxy status` is a read-only local probe: it checks the socket's
file type and owner-only mode, then sends only `GET /readyz` over that Unix
socket. It does not start a daemon, read the runtime token, inspect request
arguments, or contact a model provider. It reports unavailable, running but
unready, or ready; a stale socket file is unavailable. A running version is
reported only when the daemon's readiness response carries a valid build
version. Custom socket paths are used for probing but redacted from status
output; platform defaults are shown as safe platform paths/aliases. Requests
over the socket use the runtime bearer token except for the explicitly
documented tokenless local routes and owner-session calls.
`KEI_TOKENLESS_OWNER_SESSION` defaults
on for local desktop installs and off for server deployments; set it to `false`
to disable. When enabled, the mode-0600 socket binds requests that omit a
session to a named session for the v2 bundle's verified installation subject.
The tokenless owner-session routes are `POST /v1/authorize` and
`/v1/credentials:release`. The Unix socket also accepts tokenless
`POST /v1/mcp-manifests:sync` from the local harness: it accepts MCP tool
metadata only, resolves the connector from the verified bundle, and submits a
candidate with the runtime credential. It never grants access; an admin must
approve the candidate and the refreshed bundle must contain that exact hash
before calls are permitted. This route is not served on TCP. The socket also
accepts tokenless `POST /v1/diagnostics/tool-outcome` as a separate local,
content-free hook relay; it validates a bounded event, requires fresh cached
admin eligibility, and best-effort forwards through the daemon's fixed
first-party exporter. The route is never served on TCP, does not use the
owner-session setting, and never changes audit or authorization. The owner-only
Unix socket also accepts tokenless process-context routes:
`POST /v1/process-spawn:mint`, `POST /v1/process-spawn:consume`,
`POST /v1/process-spans:start`, and `POST /v1/process-spans:end`. These carry
only run correlation, a one-use handle, the explicit harness tag, and bounded
exit classification. The daemon validates active parents and first-party
eligibility; these routes do not authorize tools, resolve credentials, or run
on TCP. The subject is rebound on bundle refresh and its session is ended if
the subject disappears or changes. If the current v2 bundle
does not provide a usable subject, tokenless calls fail closed with
`owner_subject_unavailable`. `PUT /v1/session` and `POST /v1/commands:run` stay
token-only; token callers remain unchanged. The TCP listener never accepts
tokenless calls. With an OpenShell placeholder as the runtime token, the socket
also checks the caller's uid and serves only tokenless calls; see
[openshell.md](openshell.md). Unauthenticated authorize
responses omit enrollment claim URLs. Runtimes built before this change still
require the bearer token on `/v1/authorize` and will reject an unauthenticated
adapter request.

`GET /v1/policy-bundle/status` returns the schema and state of the locally
stored bundle (no policy contents and no control-plane request). Its response
schema is `kei.policy-bundle-status/v1`; `bundle_schema` is the stored
`kei.policy-bundle/v1` or `kei.policy-bundle/v2` value when recognized. The
reported schema remains available for invalid or expired stored bundles so
callers do not silently downgrade to a different authorization path.

For v2 bundles, named-session `POST /v1/authorize` calls evaluate local
`tool_policies` only for tools explicitly registered with a
`harness_executor` route. Pass the runtime-issued session ID in
`X-Kei-Session`. This is a decision-only path: the harness executes the tool;
no preflight handle or connector credential is returned. The agent is the
default agent of the authenticated runtime identity (`whoami`), never the
request's `agent_id`: omit it, or send that same agent. A request that names
any other agent, including another agent assigned to the installation, is
denied with `agent_mismatch`, and the audit event records the resolved agent.
A v2 tool absent from the bundle's `harness_executor` routes is denied as
`tool_not_registered`; the response and audit `policy_reason` direct the operator
to re-sync the harness manifest. For a registered `connector_binding` tool,
the request may include `tool_args` and `tool_context`; the runtime validates
them against the bundle's closed plan schemas, derives every operation locally,
and evaluates the complete plan before returning a decision. Inputs are accepted
only on this tenant-local socket and are never sent to the control plane or
copied to audit. Missing, malformed, or incomplete plan data denies. The harness
still executes the provider call; this endpoint returns no preflight handle,
provider result, or credential.

Registered Pi filesystem tools (`pi.read`, `pi.write`, and `pi.edit`) must also
supply the adapter's canonical absolute `resource` path. In addition to the
registered-tool policy, the PDP evaluates matching v2 `harness_policies` with a
`path:` destination using the verified session membership and Pi harness kind;
a matching path deny blocks the operation even when its tool policy permits it.
A path permit never grants the tool call. Path destinations retain glob
semantics (`path:/proc` matches that exact path; use `path:/proc/**` for its
descendants). This decision governs only the path string reported by the
adapter; the runtime does not open or pin the filesystem object. The Pi adapter
must reject symlink traversal (including parents of new write targets), recheck
the path after authorization, and pass that same normalized path to Pi. Because
Pi's built-in filesystem tools open paths by name, this is not an atomic
check-and-open guarantee against a concurrent process that can mutate those
directories; use OS-level isolation when that threat is in scope.

A request may carry the SDK's own agent run in `trace`, so a delegated
subagent's calls join its parent in the audit trail:

```json
{"trace": {"agent_run_id": "<uuidv7>", "parent_agent_run_id": "<uuidv7>", "linkage": "sdk"}}
```

A root run sends `agent_run_id` with `linkage` `none` and no parent. IDs are
lowercase UUIDv7; anything else answers `400 invalid_request` naming the field.
The runtime adds the trace session itself, so a `trace_session_id` in the
request is refused. `trace` is optional, is never a policy input, and is sent
only to a catalog that advertises `trace_ref_v1`. A request without it is
recorded at the session's root run. `POST /v1/credentials:release` accepts the
same object. Send `trace` only when the session response lists `trace_v1` in
`features`; older runtimes refuse the request.

A trusted `harness_executor` may instead request an exact-target decision by
including `connector: {connector_id, capability}` and a non-empty `resource`
alongside `tool`. The runtime verifies the connector and capability against
the local v2 bundle, then evaluates the tool policy with `connector_id`,
`capability`, and `resource_id` in the same decision. This is decision-only: it
returns no credential and does not authorize `connector_binding` tools or
provide an execution route.

Canonical MCP targets use `tool: "mcp:<connector-slug>.<upstream-tool-name>"`
on this same decision-only socket, with `mcp_manifest_hash` set to the hash of
the currently discovered tool list. The runtime accepts them only when the
verified v2 bundle contains that MCP connector, the supplied hash exactly
matches its approved manifest, and that manifest lists the exact upstream
tool. It then evaluates `harness_policies` using the canonical target and the
request's harness kind. A missing/unapproved manifest or hash drift is denied
before policy matching. The harness keeps the MCP client and executes the
upstream call itself after a permit; the runtime receives only tool metadata
for catalog registration and never receives or proxies MCP call payloads.

(The preflight/consume plan routes remain removed; complete-plan
authorization is a local decision, not a replacement invoke path.)

V1 socket behavior is
unchanged, and one-shot `kei-proxy authorize` forwards a v2 decision to the
serve daemon rather than deciding it.

There are three reasons for this design.

## 1. Speed

A harness talks to the runtime frequently — readiness probes, model profile
lookups, and chat requests — so per-request latency adds up over an agent run.
Traffic on a Unix socket stays inside the kernel. There is no TCP handshake,
no loopback routing, no TLS negotiation, and no Nagle or congestion-control
behavior. Each request costs one local IPC round trip.

## 2. Simplicity

The address is just a file path, so there is no port to choose, reserve,
or collide on. The protocol is still plain HTTP/1.1, so harnesses can use any
ordinary HTTP client with a Unix-socket dialer, for example
`curl --unix-socket /run/kei-proxy/runtime.sock http://localhost/readyz`.
Nothing new needs to be framed or versioned. Startup and shutdown are also
simple: the socket appears when the runtime is ready to accept connections
and disappears when it stops.

## 3. kei-proxy is a runtime daemon

`kei-proxy serve` is a long-running daemon that exposes its HTTP/1.1 API on a
Unix domain socket. Harness processes on the same host connect to that socket
to reach the local API: health, readiness, model profile, and chat-completion
routes. The daemon hosts both the PDP and the PEP, so every governed tool
invocation is decided and enforced locally without a subprocess or a catalog
round trip. The daemon and the harness run
independently: the daemon provides the local API, the harness connects to it.

This daemon-socket model brings three benefits:

- **Nothing is exposed on the network.** Because the socket is a file on a
  local filesystem, there is no listening port to secure, no TLS certificate
  to issue or rotate, and no network policy to write.
- **Access control comes from the filesystem.** The mode (`0600`) and owner of
  the socket path decide who can connect. Only processes running as the
  runtime's OS user can open it.
- **No port management.** The address is just a file path. There is no port to
  choose, reserve, or collide on.

### API surface

The socket serves `GET /healthz`, `GET /readyz`, `GET /v1/model-config`,
`GET /v1/agent-config`, `GET /v1/diagnostics/config` and
`GET /v1/telemetry/status` (Unix socket only), `POST /v1/authorize`, `POST /v1/credentials:release`,
`POST /v1/mcp-manifests:sync` and `POST /v1/diagnostics/tool-outcome` (Unix
socket only), `PUT/DELETE/GET /v1/session`, and the opt-in
`POST /v1/session:subjectToken` (see below). Session creation accepts only `kei.session/v2`;
the legacy `kei.session/v1` request is rejected. GET or DELETE without
`X-Kei-Session` returns `404 session_not_found`; the operations apply only to
named sessions. `GET /v1/model-config` returns the selected assigned profile's
agent ID, profile ID, model, endpoint and default flag, and for an `api_key`
profile it names where the provider key is stored (`secret_ref`, see
[Model credentials](#get-v1model-config-model-credentials-by-reference) below).
Optional `agent_id` selects an agent assigned to this runtime; without it, the
runtime's default agent is used. Optional `profile_id` selects an active profile
assigned to that agent; without it, that agent's default profile is used. A
profile ID without an agent ID is checked against the runtime's default agent.
The control plane validates both assignments, and invalid selections do not fall
back. Inference **never** goes through kei-proxy, and the harness calls the
provider directly. Governed tool authorization — the PEP — uses the local PDP on the
socket (PRs #78, #79, #80 merged). `POST /v1/authorize` is the only authorization route that does not require a
bearer token on the Unix socket; mode `0600` limits access to processes running
as the proxy's OS user. The diagnostics and process-context routes are separate
tokenless local relays and never return a policy decision. The tokenless
`GET /v1/telemetry/status` reports only cached eligibility, local veto and
credential-availability flags, and bounded receive/delivery counts and times
since daemon startup. It returns no event fields, credentials, or raw errors,
and makes no upstream request. Unauthenticated responses never include
enrollment claim URLs. This exception
is not enabled on TCP. The legacy `kei-proxy authorize` CLI
subprocess is deprecated; it delegates PDP to the remote catalog and is
retained for harnesses that have not yet migrated.

### `GET /v1/model-config`: model credentials by reference

Model API keys are kept off the socket. Coding harnesses
run as the runtime's OS user, to reach this socket and to get connector
credentials injected, so anything the socket returns is within their reach.
The runtime therefore names where an `api_key` profile's key is stored, and
the harness reads the key from the customer's credential store with its own
cloud identity: a bot's pod identity (IRSA, Azure or GCP workload identity),
or a developer's own credentials. Agentware's `resolve_model_credential`
helper does that read.

```json
{
  "agent_id": "00000000-0000-4000-8000-0000000c0002",
  "profile_id": "00000000-0000-4000-8000-0000000c0001",
  "model": "gpt-4.1",
  "endpoint": "https://api.openai.com/v1",
  "auth_type": "api_key",
  "credential_source": "reference",
  "secret_ref": "aws-secrets-manager://us-east-1/prod/discord/openai",
  "credential": "sk-…",
  "deprecations": ["model_credential_in_listing"],
  "is_default": true
}
```

| Field | Meaning |
|---|---|
| `agent_id`, `profile_id` | The selected agent and profile (see the `agent_id` and `profile_id` query parameters above) |
| `auth_type` | `api_key` or `none` |
| `credential_source` | `delivered` (credential sync wrote the key), `reference` (the customer wrote it), or absent when the control plane does not send it |
| `secret_ref` | Where the key is: `aws-secrets-manager://<region>/<name>`, `https://<vault>.vault.azure.net/secrets/<name>[/<version>]` or `projects/<project>/secrets/<name>[/versions/<n>]`. A location, not a secret: reading it needs store permission. Only for `api_key`. |
| `credential` | **Deprecated.** The key itself, during the compatibility window only (below). Always `""` for `auth_type` `none`. |
| `credential_error` | `credential_unavailable` when the runtime could not read the deprecated key; `secret_ref` still answers |
| `deprecations` | `["model_credential_in_listing"]` whenever `credential` carries a key |

**Compatibility window.** For one minor release the response still carries
`credential` for an `api_key` profile. Each such response:

- logs `WARN model_credential_listing_deprecated` with the profile id (never
  the key or the reference);
- writes a decision audit record: `tool_name` `model-config:<profile_id>`,
  `decision` `allow`, `reason_code` `model_credential_in_listing_deprecated`,
  `resources_touched` `["model:<profile_id>"]`, with the session's subject.

Set `KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false` (also `0`, `off`, `no`) to
drop `credential` now: the runtime then reads no key for this route, logs
nothing and writes no record. The following minor release removes
`credential` and ignores the variable. `kei-proxy model profile` follows the
same rules: it prints `secret_ref` and `credential_source`, prints `api_key`
with `deprecations` and a stderr warning during the window, and appends the
same record (`tool_name` `model-profile:<profile_id>`) to the audit spool
(`KEI_PROXY_AUDIT`, else the spool under `KEI_RUNTIME_STATE_DIR`).
`--metadata-only` prints the reference and never reads or prints the key.

`auth_type` `none` is unchanged: no `secret_ref`, `credential` `""`, no
warning and no record; the harness sends no `Authorization` header. A failed
key read no longer fails the route with `500 credential_unavailable`: it
answers `200` with `secret_ref` and `credential_error`.

`{"status":"no_profile"}` means no active profile is assigned to the selected
agent, or that the control plane refused the lookup (401 or 403). When the
control plane cannot be reached or gives any other answer than a profile, the
route answers `502` with the error code `model_profiles_unavailable`, as
`GET /v1/model-profiles` does; try again later. `GET /v1/models` does the same,
and answers `404 model_not_assigned` where this route says `no_profile`.

Contract fixtures for each case live in `testdata/model-config/`.

The `kei.authorize-response/v1` `decision` is `permit`, `deny`, or `unmatched`.
`unmatched` with `reason_code: no_matching_policy` means the local PDP found no
applicable policy; it is not a permit and the runtime does not defer execution.
An adapter may choose its own native decision for unmatched calls, including a
Pi shell command with no matching shell policy, while SDK and connector callers
remain on their existing non-permit paths. A matching explicit deny remains
`deny` with `reason_code: policy_deny`.

A shell line the parser cannot read is `unmatched` with `reason_code:
unsupported_shell_syntax`: Kei cannot tell which commands it runs, so no policy
decided it and the adapter's own default applies (the Pi adapter keeps blocking
this reason code). It is never a permit. It stays `deny` with `reason_code:
policy_deny` and the policy's `policy_id` when a deny target of the effective
policy appears anywhere in the raw line, including inside a substitution,
backticks or a subshell. That check reads words literally: it does not see
commands built at run time (variables, `eval`, encoded text). The audit record
of an unparseable line is `decision: unmatched` and its `policy_reason` says the
line could not be parsed. The response may also carry a bounded `syntax_code` category (for example,
`unsupported_redirection`) and a static `hint`. The bounded categories cover
expansions/substitutions, redirections, grouping, globs, background execution,
tilde/history/comment syntax, quoting, control characters, invalid command
structure/input, and parser size limits. These fields identify only the
construct category and safe next step: neither the response nor any plaintext
audit field includes the command, a snippet, an offset, or parsed arguments. The
command digest remains for audit correlation.

If the organization has an active audit encryption key, the decision record of
a request with a `shell_command` (permit, deny, or unmatched) also carries the
command as `args_ciphertext`, with `recipient_key_ids`. `kei-proxy serve`
encrypts it with age to the organization's public keys before it writes the
record. Only the holder of a matching private key can read it; Kei cannot. The
decrypted value is `{"command":"..."}`. Without a usable key the command is not
recorded in any form. The daemon loads the keys in the background, so a decision
never waits for them, and a request in the first moments after startup can be
recorded with the digest only.

`policy_deny` and `no_matching_policy` continue to mean
authorization outcomes, not parser failures. Rewriting a command does not
change policy and every revised command is independently authorized.

For a v2 bundle, a named verified installation-owner session may authorize a
tool by its name against `tool_policies` even when the catalog has no tool
registration for it. Registered tools continue through their existing routes.

Both the PEP and the PDP run in the same daemon process. The PDP evaluates
policy locally from an unsigned canonical JSON bundle, and the PEP
enforces the result on every governed invocation without a round trip to the
catalog. The socket route proposed in the closed PR #65 was rejected because
it called the catalog authorize endpoint per request and did not authenticate
the caller.

### Sessions: many in parallel on one daemon

One daemon serves many concurrent sessions, one per agent or user (owner
decision 2026-10-06, kei-openwebui gap K10; wiki "IDN contract_change: kei-proxy
multi-session socket API (session ids)"). Each session has its own subject and
its own connector credentials, and nothing it holds is visible to another.

- **Create:** `PUT /v1/session` with
  `{"schema":"kei.session/v2","source":"discord","external_id":"..."}` (or
  `"source":"cli"`) answers `201`. An optional host-controlled `agent_id` selects
  an agent assigned to this runtime installation; if omitted, the default agent
  is used. The runtime validates the selection against authenticated whoami
  assignments and pins it to the session. Per-call agent fields cannot change it. A bound service principal instead uses
  exactly one typed selector: `{"schema":"kei.session/v2","service_principal_id":"<id>"}`
  or `{"schema":"kei.session/v2","service_principal_name":"kei-bug-intake"}`;
  either request may include the same optional `agent_id` selector. Supplying
  both principal selectors is rejected. The runtime resolves the ID or
  name only in the fresh bundle identity for the selected agent; groups and the
  subject token come from that identity. Caller-supplied user, status, source,
  group, enrollment, and token fields are rejected.
  Unassigned agents and missing, ambiguous, disabled, expired, or differently
  bound principals cannot open a session. Names are resolved only among the
  selected agent's bundle identities; older bundles without
  `service_principal_name` still support the ID selector. Principal audit records use `service_principal:<id>`. Principal
  credential release remains tool-bound and supports shared connections only.
  Both forms answer `201`:

  ```json
  {"schema":"kei.session/v2","session_id":"ks_…","agent_id":"agent-…","user_id":"u-…","status":"linked","idle_ttl_seconds":1800,"features":["trace_v1"]}
  ```

  A principal session response identifies the typed subject without labeling it
  as a user: `{"schema":"kei.session/v2","session_id":"ks_…","agent_id":"agent-…","subject_type":"service_principal","service_principal_id":"<id>","idle_ttl_seconds":1800,"features":["trace_v1"]}`.
  `features` lists optional request fields this runtime accepts; `GET /v1/session`
  returns it too. `trace_v1` means `POST /v1/authorize` and
  `POST /v1/credentials:release` accept `trace`. Requests are decoded strictly,
  so send an optional field only when its feature is listed: a runtime without
  `features` answers `400` to a request with `trace`. Ignore unknown features.
  Right after `serve` starts, `GET /v1/session` can wait up to 2 seconds for
  the control plane's first answer, so that `trace` is there for a harness
  spawned at once. It does not wait when that request has failed.
  Harness hooks with a session ID, and `kei-proxy run` for a credential of the
  signed-in user, read this route too. While that first request hangs, such a
  command, or a tool call whose harness waits for its hook, can take up to 2
  seconds longer. Pi does not wait for its hook and is not delayed.
  `session_id` is opaque and unguessable (`ks_` + 32 random bytes,
  base64url), held in daemon memory only.
- **Use:** send `X-Kei-Session: <session_id>` on `POST /v1/authorize`,
  `/v1/credentials:release`, `/v1/commands:run`, and
  `GET`/`DELETE /v1/session`. A decision uses only that session's subject,
  validated agent identity, and credentials. A header, not a body field, so one
  mechanism works on every route (the bodies reject unknown fields).
- **Fail closed:** an id that was never created, has ended or expired denies
  `session_not_found`: a `deny` decision on `/v1/authorize`, a deny on
  `commands:run`, `404` on `GET`/`DELETE`.
- **End:** `DELETE /v1/session` with the header ends that session and flushes
  only its credentials. A session unused for `KEI_SESSION_IDLE_TTL` (Go
  duration, default `30m`) ends too; each use restarts the clock. Policy
  refresh revokes only the sessions whose subject the bundle no longer grants;
  installation revocation revokes all of them.
- **No cap:** sessions are served concurrently with no global lock on the
  request path, so a slow call in one session never waits on another; the
  limit is the host.
- **Not bound to the connection:** HTTP clients pool and reuse socket
  connections, so the id, not the connection, names the session.
- **CLI and hooks:** `kei-proxy authorize`, `run` and
  `hook` take `--session` (default `$KEI_SESSION_ID`) and send the header.
  Audit records (decision, command run, harness hook)
  carry `session_id`.

**Named sessions only:** a `kei.session/v1` PUT is rejected with
`invalid_request`. A request without `X-Kei-Session` is refused with
`session_required` by the socket decide route and by v2 harness and
unregistered-tool authorization. The empty session ID is never stored and holds
no credentials. Create a named session with a `kei.session/v2` PUT and send its
ID as `X-Kei-Session`.

### Session credentials (`KEI_CREDENTIAL_RELEASE=identity`)

With `KEI_CREDENTIAL_RELEASE=identity` (default `legacy`, which changes
nothing), a linked user `PUT /v1/session` or an accepted principal session makes
one call to the identity service's
`POST /api/v1/connectorCredentials:resolve` with the runtime token
and the subject's token in `X-Kei-Subject-Token`. A tokenless owner session may
also load credentials when the fresh verified bundle contains a linked identity
for the exact installation-owner user; the daemon uses that identity's subject
token, never the installation token or caller input. Missing linked identity or
subject token means no credentials are loaded and connector use denies. The call
goes to `KEI_CREDENTIAL_RELEASE_URL`, or to the runtime control plane when that
is unset. I11 requests carry a generated `X-Request-ID`; failed-load warnings
include only the target hostname and safe request IDs for log correlation.
Principal sessions use the principal token from the verified bundle and never
accept a caller-supplied token; their releases are tool-bound and shared-only.
The client does not follow redirects, so runtime and subject credentials cannot
be forwarded to a redirect target. Credentials live only in each session's daemon-
memory store. Ending a session, owner-session reconciliation on
bundle refresh, revocation, or daemon exit zeroes and drops that session's
credentials. A provider 401 triggers one single-provider re-fetch and one retry,
and after that the call is denied. The daemon sets `RLIMIT_CORE=0` so it never
core-dumps them.

**No socket route returns a connector credential** outside
`POST /v1/credentials:release`, and only the opt-in
`POST /v1/session:subjectToken` below returns a principal subject token. Any
process running as the proxy's OS user can reach the owner-only socket. Only the explicitly configured owner
routes listed above use that same-UID boundary without a bearer token; session
creation and command execution remain token-authenticated. Credentialed work runs
inside the daemon instead, through the route below.

### Removed: `POST /v1/connectors:invoke`

The daemon no longer executes connector API calls and `kei-proxy connector
invoke` is gone (the runtime is decision-only; the
preflight/consume plan path went with it). The socket answers `404` for
`POST /v1/connectors:invoke`, `POST /v1/preflight` and `POST /v1/consume`.
Credential resolution for `POST /v1/commands:run` (below) is unchanged.

### `POST /v1/commands:run` (`KEI_CREDENTIAL_RELEASE=identity`)

In identity mode, `kei-proxy run [--connector <id>] [--harness-kind <kind>] -- <cmd> [args...]`
is a thin client of this route. It sends `kei.command-run-request/v1`:
`{argv, env, dir, connector, agent_id, harness_kind}`. `env` is its own environment, in which
`KEY=kei://connectors/<id>/<field>` values are credential references, left
unresolved. The daemon:

1. **Authorizes each reference.** The local PDP decides it with the session
   subject, as connector capability `credential` on resource
   `kei://connectors/<id>/<field>`. That's the capability and resource the
   catalog decides on the legacy path. The bundle must register a
   `credential` tool and binding for the connector, and a policy must permit
   it.
2. **Resolves each reference.** With connector descriptors in the bundle,
   an `opaque_ref` reference must equal the descriptor's `credential_ref` and
   resolves from the tenant secret store inside the daemon (from daemon
   memory for a `shared` connector, see below), with the same deny
   codes; a `per_user`
   `oauth` reference resolves from the session-held credential. Without
   descriptors, only the `token`/`access_token` field of a session OAuth
   provider (github, gmail, google_drive, linear) resolves; anything else
   denies.
3. **Spawns the child** with exactly the request's `env`, with the resolved
   values in place of the references. The daemon's own environment is never
   added. A bare command name is looked up on that env's `PATH`, in `dir`.
4. **Streams the result** as NDJSON frames (`kei.command-run-stream/v1`):
   `{"stream":"stdout"|"stderr","data":<base64>}`, then one
   `{"done":{"decision","reason_code","exit_code"}}`. Resolved values are
   redacted from the child's output as `[REDACTED]` before it is framed. Only
   exact matches are redacted, as on the legacy path; an encoded form of the
   value is not.
5. **Writes** a `kei.proxy-run-event/v1` audit event.

**MCP route key.** When the `/mcp/{slug}` listener is enabled
(`KEI_PROXY_MCP_LISTEN_ADDR`, default `127.0.0.1:8086`) and the request names
a live, linked named session, the daemon mints a route key for that session,
its agent (`agent_id`, else the runtime identity's agent) and `harness_kind`
(`^[a-z][a-z0-9_]{0,31}$`; without it, `harness:<kind>` policy sources do not
match). The key goes to the child only, as `KEI_MCP_ROUTE_KEY`; a caller's own
`KEI_MCP_ROUTE_KEY` entry is dropped. It is redacted from the streamed output,
never written to audit, and revoked when the child exits (or the session ends).
Credential references are then optional, so `kei-proxy run --harness-kind
claude_code -- claude` launches a harness whose rendered MCP config reads the
variable. An ended or unlinked session denies `session_not_found` or
`subject_unlinked` before the child starts.

The client relays the frames to its stdout and stderr and exits with the
child's exit code: 128+N if a signal killed it, and 127 if it could not start.
A denial exits 1, or 2 when there is no reference, and the reason goes to
stderr. With no daemon, no session, a daemon in legacy mode (404) or a
rejected token, it fails closed with exit 1. The CLI process never holds a
connector credential.

**stdin is not passed through.** The child reads an empty stdin (`/dev/null`).
A command that needs input must take it from a file or argument. If the
client disconnects, the request is canceled and the child is killed.

### `GET /v1/agent-config` (Unix socket only)

The configuration the platform assigned to this installation's agent, so the
harness config names no model and no connector ID. It is token-authenticated
(no tokenless owner access), served only on the owner-only Unix socket (never
TCP), and built from memory: the verified v2 bundle for the runtime identity's
default agent (never a caller-supplied agent) plus a model-profile metadata
snapshot that the policy refresher fetches after a sync (when none is held,
the bundle assigns another profile, or it is older than 10 minutes). The route
itself makes no provider and no control-plane call. It is metadata only:
no credential, secret reference or secret backend; credentials come only from
`POST /v1/credentials:release` after an allow.

```json
{
  "schema": "kei.agent-config/v1",
  "model_profile": {"profile_id": "…", "status": "active", "model": "…", "endpoint": "https://…", "is_default": true},
  "connectors": [
    {"connector_id": "…", "name": "acme-github", "kind": "native", "base_url": "https://…",
     "tools": [{"tool": "github.read_repo", "operations": ["read-repository"], "binding_version": "v0.19.0", "resource_template": "repos/{owner}/{repository}"}]}
  ]
}
```

- `model_profile` is the agent's assignment in the bundle (`agent_model_profiles`);
  `model`, `endpoint` and `is_default` appear only while the snapshot's
  profile is that active assignment. It is absent when the agent has none.
- `connectors` are the descriptors bound to the agent
  (`agent_connector_bindings`), each with the registered `connector_binding`
  tools routed through it. `connection`, `base_url`, `binding_version` and
  `resource_template` are omitted when the bundle does not carry them;
  `connection` (the contract connection the installation uses, for example
  `pat` or `user_oauth`) and `base_url` (the resolved https provider origin)
  come from the descriptor (contracts v0.21.1). A bundle without a descriptor
  `base_url` falls back to its Grafana or `http_api` origin.
- `503 agent_config_unavailable` when the runtime identity, its default agent,
  or a fresh verified v2 bundle is unavailable.

`GET /v1/model-config` is unchanged.

### `POST /v1/credentials:release` (`KEI_CREDENTIAL_RELEASE=identity`)

A sibling of `/v1/authorize` on the owner-only socket. The agentware
SDK calls it over the Unix socket **after an allow decision**: the daemon makes
a fresh decision and, only on allow, releases the session-held connector
credential. A v1 connector-only request keeps the legacy behavior. For a v2
harness-executor tool, include both `tool` and
`connector{connector_id, capability}`; the daemon checks the named tool against
the trusted installation agent and live named session, verifies the connector
and capability in the v2 bundle, and evaluates the tool policy with the exact
connector/capability/resource context. For a v2 `connector_binding` tool,
include the same `tool_args` and `tool_context` used for authorization. The
runtime re-derives and re-evaluates the complete registered plan and verifies
that the requested credential resource is the planned resource or its declared
parent scope. For a `connector_binding` tool, `connector` is optional: the
daemon derives `connector_id` from the tool's verified binding and
`capability` from the plan operation whose resource is the requested
`resource`, so the harness never handles a connector ID. A caller that still
sends `connector` must name the bound connector (otherwise
`tool_not_registered`); when no single operation matches the resource, the
release denies with `operation_plan_invalid`. Releases without a registered
`connector_binding` tool and `tool_args` still require
`connector{connector_id, capability}` (`400 invalid_request`). `shared` and `per_user` credentials retain their existing
session/audience constraints; mismatches, unsupported models, a deny, or
unavailable credentials return no credential. Optional `on_behalf_of` is forwarded only
for audit attribution and never affects authorization. The request is
`kei.credential-release-request/v1` (the session in `X-Kei-Session`); the answer is
`kei.credential-release-response/v1` — `decision`, the `credential` value
with its `expires_at`, or a typed `reason_code` and no credential, never a
fallback. An unrecognized credential-service failure returns
`credential_release_failed`; its structured reason identifier appears in the
deny reason and audit record. Unstructured failure text is omitted. For an
owner session with no linked subject token, `no_session` indicates that the
owner identity may be unlinked or owner connections may be off. Link the owner
identity or run `kei bot connections enable` to enable owner connections.
On an allow, `credential.resource` is the credential's actual
connector audience (as returned by the credential service), not the policy
target supplied in the request. Audit events use
`invoking_subject=user:<id>` (or the typed session principal) and may carry the
harness-provided type-prefixed `on_behalf_of`.
`POST` only: any other method, and a daemon without session credential
release, answers `404`. The value is held in session memory and flushed when
the session ends; it is never logged or printed.

For a v2 harness-executor tool, a credential is released only when the tool
policy that permitted the call has a selector whose `connector_id` is exactly
the requested connector. A tool-only permit (no `connector_id`) and
an access grant (its target names only the tool) still permit the tool call on
`/v1/authorize`, but the release denies with `connector_not_named` and no
credential; the audit record is the same deny record as any other release
deny. The check reads only the in-memory bundle. A direct capability permit
(a check with no `tool` selector) never permits a harness tool, so it releases
nothing. For an operation with an eligible tool policy that also names its
`capability` and exact opaque `resource`, that operation-scoped policy is
required for release; broader tool/connector permits cannot bypass its resource
condition. Resource strings are matched literally, without parsing or
normalization. `connector_binding` tools are unchanged: the bundle binds each
one to exactly one connector, and its release re-evaluates the complete plan
for that connector.

A permit that names a connector matches only a call that names the same one, on
`/v1/authorize` too. A harness that uses the connector's credential sends the
same `connector{connector_id, capability}` and `resource` on both calls; without
`connector`, `/v1/authorize` denies with `no_matching_policy`. `capability` must
be one the connector declares in the bundle (`capability_not_registered`).

**Known limitation.** Time-bound (JIT) access grants cannot name a connector
from the CLI or console yet, so they allow the tool call but release no
connector credential (`connector_not_named`). The catalog can already store a
grant's `connector_id` (catalog#530); setting it from the CLI and console is
tracked as tech debt. Until then, use group policy grants that name
the connector.

#### A user's own OAuth connection to a built-in provider

For a tool-bound release of a `per_user` `oauth` connector that is not an MCP
connector (Gmail, Google Drive, GitHub, Linear), the daemon releases the session
user's own connection to the connector's provider. The decision is the same: the
permit must name exactly this connector. `issuer` and `resource` are empty, and
`expires_at` is empty for a token that does not expire.

The token comes from session memory. If it is missing or expires within two
minutes, the daemon first fetches it again from the identity service. It never
releases an expired token: when no valid one is available, the release denies
(for example `credential_provider_unavailable` or `credential_not_connected`).
A connection belongs to the user and the provider, so two connectors for the same
provider in one workspace use the same account.

#### Tenant-stored (`opaque_ref`) credentials

When the connector's bundle descriptor has `credential_source: opaque_ref`
(for example a postgres DSN), the daemon does not ask the identity service.
After the same full decision (and plan re-evaluation for a `connector_binding`
tool), it reads the secret from the runtime's own secret store
(`KEI_SECRETS_BACKEND`) using the descriptor's credential reference:

- a `kei://connectors/<id>/<field>` reference is looked up in the connector
  reference index that `kei-proxy credential sync` wrote (in
  `KEI_RUNTIME_STATE_DIR`). The entry is either a secret Kei delivered or an
  external `credential_ref` (the customer's own secret name) that
  sync found in the configured store;
- the index entry's backend must equal the descriptor's `credential_backend`.

The response has the same shape as an OAuth release: `credential.connector_id`,
`account_model` (`shared`), and the value in `access_token`. `issuer` and
`expires_at` are empty, because a tenant-stored secret has neither, so request
it again for each call. Only a tool-bound request (`tool` plus `connector`)
for a `shared` connector is released. Secret-store connectors use the shared
account model only (owner decision 2026-11-15). Every failure denies with no
credential:

| `reason_code` | When |
|---|---|
| `connector_not_registered` | The bundle has no descriptor for the connector |
| `account_model_not_supported` | The descriptor's `account_model` is missing, `domain_delegation`, or `per_user` (a tenant-stored secret is one shared account) |
| `credential_source_not_supported` | The request names no `tool` |
| `credential_unavailable` | The secret was never delivered or resolved, `credential sync` ran with another state directory, no secret store is configured, or the read failed |
| `credential_backend_mismatch` | The index entry is for another backend, or names another connector or field |
| `descriptor_invalid` | The descriptor's reference does not name this connector |

The value and its secret reference are never logged, never written to an audit
record, and never part of a reason. The audit record of a release has
`credential_kind: secret_store`.

#### Served from daemon memory

An allowed release never waits on the secret store. The serve daemon keeps the
credentials of `shared` `opaque_ref` connectors in memory and reads that
memory on the call path:

- **Prefetch.** When a session starts (`PUT /v1/session`, and the tokenless
  owner session), the daemon loads every `shared` `opaque_ref` connector in
  the verified bundle that it does not hold yet, before answering the session
  request. Each read is bounded by the store timeout (5s) and the reads run in
  parallel. When the bundle changes, the new connectors load in the
  background.
- **Calls.** A release reads memory only. A connector whose load failed, or
  that is not loaded yet, denies at once with the load's reason code
  (`credential_unavailable` for a store failure); the call never blocks.
- **Refresh.** A background loop reloads each value every 5 minutes, and at
  once when the bundle changes, so a rotated secret is picked up. A failed
  load is retried with exponential backoff (1s, doubling, up to 5 minutes).
  If a refresh fails with `credential_unavailable` (a store outage), the
  value already loaded keeps being served, so running sessions are not
  broken by an outage.
- **Drop.** A value is dropped when its connector leaves the bundle, when its
  `credential_ref` or `credential_backend` changes, when the last live
  session ends, when the installation is revoked, and on daemon exit.
- **Never persisted.** Values live only in the daemon's memory: never on
  disk, in a log line (load failures log only the connector ID, reason code
  and failure count), or in an error.

The audit record of a release is unchanged: one row per call, with
`credential_kind: secret_store`. `POST /v1/commands:run` reads the same
memory for a `shared` `opaque_ref` reference.

### `POST /v1/session:subjectToken` (opt-in, `KEI_EXPORTABLE_SERVICE_PRINCIPALS`)

Returns the subject token of a bound service principal to a caller that holds
that principal's session (owner decision 2026-11-01). It exists for a workload
that must present the principal's raw `typ=subject` JWT to a service that
verifies it itself, such as the analytics Open WebUI sidecar, which
authenticates the seed Job as `analytics-seed`. It is **off by default**.

Send `X-Kei-Session` with the ID of a principal session (`PUT /v1/session` with
`service_principal_id` or `service_principal_name`) and an empty body or `{}`:

```sh
curl --unix-socket /run/kei-proxy/runtime.sock -X POST \
  -H "Authorization: Bearer $KEI_RUNTIME_TOKEN" -H "X-Kei-Session: $SESSION" \
  http://localhost/v1/session:subjectToken
```

```json
{"schema":"kei.subject-token/v1","subject_token":"<jwt>","expire_time":"2026-11-01T19:00:00Z","service_principal_id":"<uuid>"}
```

The token always comes from the **current verified bundle**, never from the
caller or from the token the session was opened with, so a caller that
re-fetches gets the token of each refreshed bundle. The catalog reissues the
bundle within 1 h of the earliest embedded token expiry and the runtime polls
it every 60 s by default, so the token returned normally has at least ~1 h
left and at most ~8 h. The response is sent with `Cache-Control: no-store`.

Every guard fails closed, in this order:

| Guard | Status | `error.code` |
|---|---|---|
| Runtime bearer token missing or wrong (the route is never tokenless, even with `KEI_TOKENLESS_OWNER_SESSION`) | `401` | `invalid_runtime_token` |
| `KEI_EXPORTABLE_SERVICE_PRINCIPALS` unset or empty | `403` | `subject_token_export_disabled` |
| A body other than empty or `{}` | `400` | `invalid_request` |
| No `X-Kei-Session`, or an unknown, ended or idle-expired session | `404` | `session_not_found` |
| A user session, or a revoked principal session | `403` | `principal_session_required` |
| Runtime identity or local PDP not resolved yet | `503` | `runtime_identity_unavailable` |
| Bundle not active (cold, refresh-stale, subject snapshot stale, expired, invalid, unsupported, revoked) | `503` | the decision's runtime-state code, for example `subject_snapshot_stale` or `policy_bundle_expired` |
| Principal no longer bound to this runtime's agent in the current bundle, or its identity expired | `403` | `service_principal_unavailable` |
| Principal's name not in `KEI_EXPORTABLE_SERVICE_PRINCIPALS` | `403` | `service_principal_not_exportable` |
| Token missing or with less than 60 s left (retry after the next refresh) | `503` | `subject_token_expiring` |

A refresh-stale bundle still decides `/v1/authorize` calls, but this route
refuses it: it hands a bearer out of the daemon, so it requires an active
bundle.

**`KEI_EXPORTABLE_SERVICE_PRINCIPALS`** is a comma-separated list of service
principal **names** (`service_principal_name` in the bundle), for example
`KEI_EXPORTABLE_SERVICE_PRINCIPALS=analytics-seed`. Blank entries are ignored.
Unset or empty, the default, turns the route off. A principal is matched by the
name the current bundle gives it, not by anything the caller sends; a principal
without a name in the bundle can never be exported.

**Audit.** Every request that passes runtime authentication, except one
rejected as `invalid_request`, writes one decision record (`tool_name: kei:session.subjectToken`, `decision`
`allow`/`deny`, `reason_code`, `invoking_subject` and `resources_touched`
`service_principal:<id>`, `session_id`, the runtime's agent). An issue records
`policy_reason: "subject token issued; expire_time=<RFC3339>"`; the catalog's
`audit:flush` rejects unknown record fields, so the expiry travels in that
existing field. The token is never written to audit or logs, and the route
logs no header value.

**Threat model.** Anything that can reach the owner-only socket and holds the
runtime token and a principal session can obtain a bearer token for that
principal, valid for up to ~8 h, and use it anywhere that accepts the
principal's subject token, outside Kei's local PDP. Ending the session or
unbinding the principal stops new issues but does not revoke a token already
handed out. That is why the route is opt-in per principal name: list only
principals whose subject token a co-located workload genuinely needs, and give
those principals only the bindings that workload needs.

### Same-host daemon and harness (primary deployment)

On a bare-metal or VM host, run `kei-proxy serve` as a system service. The
harness connects to the socket at the default path
`/run/kei-proxy/runtime.sock`. Both processes run under the same OS user so the
harness can open the socket.

With systemd, provision the runtime directory and user:

```ini
# /etc/systemd/system/kei-proxy.service
[Service]
User=kei-runtime
RuntimeDirectory=kei-proxy
ExecStart=/usr/local/bin/kei-proxy serve
Environment=KEI_RUNTIME_TOKEN=kh_live_...
Environment=KEI_RUNTIME_CONTROL_PLANE_URL=https://...
```

The service manager creates `/run/kei-proxy` owned by `kei-runtime` and removes
it when the service stops. The harness process, also running as `kei-runtime`,
opens the socket directly. Restart this system-level unit with
`sudo systemctl restart kei-proxy.service` after replacing the binary. The
`kei upgrade` command does not restart a system-level unit; it can restart the
supported user-level serve agent described below, but it does not use `sudo`.

### Serve process lifecycle and upgrades

`kei-proxy serve` is a foreground daemon; the command itself does not install a
service or daemonize. Use a service manager or container supervisor when the
runtime must survive logout, reboot, or process failure. This is an OS lifecycle
choice, not a Kei policy requirement. For an interactive local harness, running
`kei-proxy serve` in its own terminal is also valid, provided it remains running
and the harness uses the same socket path and OS user.

After `kei upgrade` replaces the binaries, it restarts the recognized user-level
serve agent if one is installed. It also attempts to restart the standard
runtime LaunchAgent (`com.haikeilabs.kei-runtime`) on macOS. If a custom wrapper
runs `serve` under that runtime agent, the wrapper is restarted by that path;
the serve-specific stale-process warning may still report its PID because it
only recognizes the dedicated serve-agent label. Check `kei doctor` or
`launchctl print` before stopping a reported process.

- macOS LaunchAgent: `~/Library/LaunchAgents/com.haikeilabs.kei-proxy-serve.plist`
  (`launchctl kickstart -k gui/$(id -u)/com.haikeilabs.kei-proxy-serve`)
- Linux systemd user unit: `~/.config/systemd/user/kei-proxy-serve.service`
  (`systemctl --user restart kei-proxy-serve`)

Those commands restart an existing service; they do not install one. `kei`
currently has no `kei-proxy serve install` command. The following is a manual
macOS user LaunchAgent setup. A system-level Linux unit such as the example
above must be restarted through its own service manager.

#### Install a macOS LaunchAgent

A LaunchAgent runs as the logged-in user and starts at login. Check whether an
existing LaunchAgent already starts `kei-proxy serve`; do not install a second
agent for a process that is already supervised. Before loading a new agent,
stop any existing `kei-proxy serve` process so the new process can own the
socket and runtime state. Find the installed binary with `command -v kei-proxy`
and use its absolute path below; launchd does not use your interactive shell's
`PATH`.

Create the LaunchAgents and log directories if needed:

```sh
mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
```

Create `~/Library/LaunchAgents/com.haikeilabs.kei-proxy-serve.plist` with this
content, replacing the binary path, control-plane URL, and token locally. Use
the same runtime installation credential and control-plane URL configured for
your runtime. `serve` reads these values from its environment and has no
`--config` option.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>com.haikeilabs.kei-proxy-serve</string>
  <key>ProgramArguments</key>
  <array>
    <string>/absolute/path/to/kei-proxy</string>
    <string>serve</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/USERNAME/Library/Logs/kei-proxy-serve.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/USERNAME/Library/Logs/kei-proxy-serve.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>KEI_RUNTIME_CONTROL_PLANE_URL</key>
    <string>https://runtime.haikeilabs.com</string>
    <key>KEI_RUNTIME_TOKEN</key>
    <string>REPLACE_WITH_RUNTIME_TOKEN</string>
    <key>KEI_LOG_FILE</key>
    <string>/Users/USERNAME/Library/Logs/kei-proxy/serve.log</string>
  </dict>
</dict>
</plist>
```

`KEI_LOG_FILE` makes kei-proxy write its own log and keep it to three files of
5 MiB (see [log files](architecture.md#log-files)). It must differ from
`StandardErrorPath`, which launchd never shortens and which still gets crash
reports. If you add the setting to an agent you already have, the old
`kei-proxy-serve.log` stays as it is. To free its space, stop the agent, delete
the file and start the agent again.

This direct-environment example stores a second plaintext copy of the runtime
token in the plist. Mode `0600` restricts access by other local accounts, but
does not encrypt the file. Prefer a wrapper that retrieves the token from your
secret manager at launch when available; Kei does not currently provide that
wrapper. If you use this simpler fallback, set the plist to owner-only
permissions (`chmod 600`) and do not put the real token in shell commands, shell
history, or source control. When rotating the runtime token, update the plist
and reload the agent using the commands below.

If this label is already loaded, boot it out before reloading the definition:

```sh
launchctl bootout "gui/$(id -u)/com.haikeilabs.kei-proxy-serve"
```

Validate and load the agent:

```sh
PLIST="$HOME/Library/LaunchAgents/com.haikeilabs.kei-proxy-serve.plist"
chmod 600 "$PLIST"
plutil -lint "$PLIST"
launchctl bootstrap "gui/$(id -u)" "$PLIST"
launchctl print "gui/$(id -u)/com.haikeilabs.kei-proxy-serve"
kei-proxy status
```

To restart it manually, run the `launchctl kickstart` command above. To apply
changes to the plist, unload and load it again:

```sh
launchctl bootout "gui/$(id -u)/com.haikeilabs.kei-proxy-serve"
launchctl bootstrap "gui/$(id -u)" "$PLIST"
```

To remove the agent, `bootout` it and then delete the plist. When installed at
the standard path, `kei upgrade` detects and restarts this agent automatically.

If `kei upgrade` finds a `kei-proxy serve` process not managed by either
recognized service path (for example, one started by hand or by a harness), it
reports the PID and does not kill it. Restart it through the program or
supervisor that started it. A custom wrapper under the runtime LaunchAgent may
already have been restarted even if the serve-specific warning lists its PID;
verify the loaded job and binary version before stopping it. For a foreground
terminal, stop it with Ctrl-C and relaunch
`kei-proxy serve` in the same configured environment; for an unmanaged
background process, stop the reported PID and relaunch it. A replaced binary
does not change the code in an already-running process.

### Docker same-container deployment

When the harness and runtime share a container image, run `kei-proxy serve` as a
background process (e.g., a supervisor or an init script) and have the harness
connect over the socket at the agreed path. The socket lives on the container's
own filesystem so no volume mount is needed.

Run only `kei-proxy serve`. It sends the control-plane heartbeat itself and is
the one process that runs the policy refresher and audit collector for its
state directory, so do not also start `kei-proxy runtime heartbeat` or
`kei-proxy collector --poll` in the container. A `runtime heartbeat` started
beside `serve` refuses to run; a `serve` started after a heartbeat already owns
the state directory exits non-zero. See "Runtime heartbeat" in the README.

For the existing OpenWebUI deployment the runtime also keeps its TCP listener on
`KEI_PROXY_LISTEN_ADDR` (default `127.0.0.1:8085`, loopback only). An Open WebUI
in the same container reaches it at `http://127.0.0.1:8085/v1`. One in another
container needs an explicit wider address (see [The TCP listener](#the-tcp-listener)).

### Optional: companion container in Kubernetes

In Kubernetes you can run the runtime as a companion container in the same pod
as the harness, sharing a socket volume. This topology is optional and
functionally identical to the same-host model above.

```yaml
spec:
  securityContext:
    runAsUser: 10001
    runAsGroup: 10001
  volumes:
    - name: kei-proxy-run
      emptyDir:
        medium: Memory
  containers:
    - name: harness
      image: example/harness
      env:
        - name: KEI_RUNTIME_SOCKET_PATH
          value: /run/kei-proxy/runtime.sock
      volumeMounts:
        - name: kei-proxy-run
          mountPath: /run/kei-proxy
    - name: kei-proxy
      image: kei-connector-runtime
      args: ["serve"]
      env:
        - name: KEI_RUNTIME_TOKEN
          valueFrom:
            secretKeyRef: {name: kei-runtime, key: token}
      volumeMounts:
        - name: kei-proxy-run
          mountPath: /run/kei-proxy
```

Mount an `emptyDir` volume at `/run/kei-proxy` in both containers and run both
with the same UID (the socket is owner-only). The harness finds its runtime at
the fixed path without service discovery. For Cloud Run multi-container
services, declare an in-memory volume and mount it at `/run/kei-proxy` in the
ingress (harness) container and in the kei-proxy companion.

### Harness client example (Go)

The socket carries the same HTTP API as TCP. Configure the harness's existing
HTTP client with a Unix-socket transport and keep using the usual HTTP URL
(the hostname is ignored by the dialer):

```go
socketPath := "/run/kei-proxy/runtime.sock"
transport := &http.Transport{
    DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
        return (&net.Dialer{}).DialContext(ctx, "unix", socketPath)
    },
}
client := &http.Client{Transport: transport}
req, err := http.NewRequestWithContext(ctx, http.MethodGet,
    "http://localhost/readyz", nil)
```

For model, session, and other authenticated routes, add the runtime token using
the same bearer-auth mechanism as the TCP client. Do not put the token in the
URL or log it. Do not pass the runtime token to a harness solely for
`POST /v1/authorize`; the owner-only socket is the caller boundary for that
policy-only route.

### Rollout checklist

1. Deploy the runtime version that supports the socket. `serve` creates the
   socket and continues to provide the TCP listener for compatibility.
2. Make the socket directory writable by the runtime user. For a host service,
   provision `/run/kei-proxy` for that user. For a companion container in
   Kubernetes, mount a shared `emptyDir` volume at `/run/kei-proxy` in both
   containers and run them with the same UID.
3. Update the harness client to dial `KEI_RUNTIME_SOCKET_PATH` (default
   `/run/kei-proxy/runtime.sock`) and confirm `GET /readyz` succeeds through
   that client. Keep bearer authentication for model and session routes; the
   local `POST /v1/authorize` route is the sole socket-only exception.
4. Keep the TCP listener on its loopback default (`127.0.0.1:8085`) and do not
   publish the port. A client in another container needs an explicit wider
   `KEI_PROXY_LISTEN_ADDR` during rollout; remove it once that client uses the
   socket.
5. Confirm runtime logs contain `runtime_unix_listener_started` with the
   expected path and mode. A stale socket file left by a crash is replaced
   automatically. An active socket at the path (another runtime is serving),
   a regular file at the path, or a socket directory the runtime user cannot
   write is reported as `runtime_unix_listener_failed` and prevents startup.

## The TCP listener

`serve` still opens the TCP listener on `KEI_PROXY_LISTEN_ADDR` for the
existing Docker same-container OpenWebUI deployment. It defaults to
`127.0.0.1:8085`, loopback only, so nothing outside the host or container can
reach it. Binding beyond loopback takes an explicit address, such as
`KEI_PROXY_LISTEN_ADDR=0.0.0.0:8085`, and `serve` logs the WARN
`runtime_http_listener_not_loopback` at startup when it does. The governed
surface is the owner-only Unix socket; do not publish the TCP port.
