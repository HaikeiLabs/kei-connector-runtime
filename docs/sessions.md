# Runtime sessions

A runtime session is the runtime-held identity context for a request. The request names a session by its opaque ID; it does not supply a subject. The runtime resolves the subject when it creates the session, and the local PDP uses that stored subject for policy evaluation (`pkg/pdp/pdp.go:33-44,84-110,174-206`). A linked session's groups for policy matching come from the verified policy bundle, not from caller input or the session's recorded group list (`pkg/pdp/session.go:27-35`).

For tokenless desktop owner calls, when that mode is enabled and the verified owner subject is available, the runtime creates a pinned named session from the installation-owner subject in the active bundle (`runtime/socket_authorize.go:224-286`). An unauthenticated owner-route request without `X-Kei-Session` is bound to that named owner session before authorization (`runtime/socket_authorize.go:667-704`).

Authorization takes one live-session subject snapshot and uses it for both
policy evaluation and audit attribution. A session ended before that snapshot
is denied as `session_not_found`; an end after the snapshot cannot erase the
subject from the in-flight decision or make it appear `subject_unlinked`.


## Create and lifetime

Use `PUT /v1/session` with a `kei.session/v2` request to create a named session. The runtime resolves the subject from the requested identity source and returns the new session ID; callers send it as `X-Kei-Session` on later requests (`runtime/socket_authorize.go:806-890`). The removed `kei.session/v1` schema is rejected with `invalid_request`. In code, `Sessions.Create` makes an opaque `ks_` ID and an independent session (`pkg/pdp/session.go:182-206`). The daemon-owned installation-owner session uses `CreatePinned` (`runtime/socket_authorize.go:264-275`).

Regular named sessions expire after the configured idle TTL (30 minutes by default) and are recycled after the eight-hour maximum age (`pkg/pdp/session.go:63-65,96-97,236-264`). A session can also end through an explicit `DELETE /v1/session`, revocation, or daemon exit (`pkg/pdp/session.go:266-289,339-369`; `runtime/socket_authorize.go:745-760`). The pinned owner session does not expire from idleness; owner-session reconciliation ends and recreates it from the currently verified bundle subject (`runtime/socket_authorize.go:237-286`).

## Credential-load lifecycle

When identity credential release is enabled, linked sessions use an in-memory credential cache scoped to the runtime installation and user. Opening another chat for that user reuses the loaded credentials; ending a chat detaches only that chat, so its replacement does not repeat the I11 credential load. Bound OAuth MCP credentials are prefetched at session start and held in the same user-scoped cache. The cache is flushed when the installation is revoked or the daemon exits; policy reconciliation also flushes credentials for revoked sessions. Unreferenced user entries are zeroed after eight hours without an active chat, limiting idle credential retention while outliving the normal 30-minute session sweep.

`PUT /v1/session` includes `credential_status` so harnesses can distinguish credential setup from session creation: `ready` means the credential load completed, `partial` means the load completed but one or more bound MCP prefetches failed, `unavailable` means the identity credential load failed after transient retries, `not_applicable` means this subject has no linked subject token, and `not_configured` means credential release is disabled. Session creation remains successful if credential loading is unavailable; the response status is diagnostic, and credential use continues to fail closed. `GET /v1/session` reports the status while that chat session is active.

Session failures are distinct:

- `session_not_found` means an ID was never created, has ended, or expired from idleness (`pkg/pdp/session.go:55-57,300-316`).
- `session_revalidation_required` is returned when a named session reaches its maximum age and is recycled; the caller must create a fresh session (`pkg/pdp/session.go:59-65,240-249,293-316`).
- `session_required` means the authorization path requires a named session and the request supplied no session ID. For example, v2 registered harness-tool authorization refuses the empty session ID (`pkg/pdp/pdp.go:240-261`). The unregistered-v2-tool authorization added in runtime PR #241 has the same named-session requirement (`pkg/pdp/pdp.go:253-274` in that PR).

## Requests without a session

A request that names no session carries the empty session ID. The runtime never stores it or treats it as live, and it has no credential store. `PUT /v1/session` rejects the legacy `kei.session/v1` schema with `invalid_request`. `GET /v1/session` and `DELETE /v1/session` without `X-Kei-Session` both return `404 session_not_found`; neither operation reads or changes the empty session ID. The tokenless owner-session rewrite can still bind a headerless owner socket request to its verified named owner session before authorization (`runtime/socket_authorize.go:667-704`).

Runtime audit events always include `session_id`; calls without a session record an empty string, while named and rewritten owner calls record the selected session ID.

## What callers should do

Create a named session with `PUT /v1/session` and `kei.session/v2`, then send the returned `session_id` as `X-Kei-Session` on governed calls. If the runtime returns `session_not_found` or `session_revalidation_required`, create a fresh named session and send the call again, with the same `span_id` if you set one. The refusal is recorded as a decision under a new span ID, and the decision on the second try keeps yours. So a refused call that is tried again shows as two records. A request without a session header has no session unless the tokenless owner-session rewrite applies.

## The trace session map (`sessions.json`)

The rest of this page is about daemon sessions, which decide who a request acts for. This section is about something else: the file kei-proxy uses to give all audit records of one conversation the same trace session ID. The file plays no part in policy decisions, credentials or sign-in.

When kei-proxy ships audit records, it looks up the conversation each record came from and adds its trace session ID. If the conversation is new, kei-proxy creates an ID and remembers it in `sessions.json`. That is how a conversation you resume days later, or after kei-proxy restarts, stays one trace. IDs are added only when the Kei control plane says it accepts them, so with an older control plane the map stays empty.

### What an entry holds

| Field | Meaning |
| --- | --- |
| `trace_session_id` | The conversation's trace session ID (UUIDv7) |
| `kind`, `harness_session_id` | The harness and its own session ID, for example `claude` and Claude Code's session ID. A session known only by its token has kind `custom` and `ks:` plus the first half of the token's hash |
| `source` | `harness`, or `ks` for a session known only by its token |
| `last_used` | When kei-proxy last looked the session up |
| `ks_keys` | SHA-256 hashes of the `KEI_SESSION_ID` tokens that belong to this session |
| `runs` | The ID of the main agent's run (`root`) and of each subagent's run |
| `minted_here` | `true` while a harness session may still take over this SDK session's ID; see [Which session keeps a shared token](#which-session-keeps-a-shared-token). Otherwise the field is not there |

The raw token is never written to the file. Neither are prompts, tool arguments or tool results.

When a hook gets no session ID from its harness, kei-proxy uses the parent process ID instead. Such a session cannot be resumed, so it is kept in memory only.

### Where it is and how long entries last

`sessions.json` is in the runtime state directory. `KEI_RUNTIME_STATE_DIR` sets that directory; the default is:

| System | Default path |
| --- | --- |
| macOS | `~/Library/Application Support/kei-proxy/sessions.json` |
| Linux | `$XDG_STATE_HOME/kei-proxy/sessions.json`, or `~/.local/state/kei-proxy/sessions.json` when `XDG_STATE_HOME` is not set |
| Linux as root, including the container image | `/var/lib/kei-proxy/sessions.json` |

- **Permissions:** the file has mode `0600`. kei-proxy creates the state directory with mode `0700`.
- **Writes:** kei-proxy writes a temporary file beside it and renames it into place, so a reader never sees half a file. It then syncs the directory to disk, so a power cut does not bring the earlier file back. It writes soon after a session or run is added, every five minutes to save `last_used`, and at shutdown. When a harness session takes over an SDK session's ID, it writes the file first and uses the ID after that. If that write or the sync fails, the harness session gets an ID of its own.
- **One writer:** only the process that owns the state directory uses the file. That is `kei-proxy serve`, or `kei-proxy runtime heartbeat` where no `serve` runs. A second one on the same directory refuses to start.
- **Expiry:** an entry expires when it has not been used for 24 hours (30 days in earlier releases). `KEI_SESSION_MAP_TTL` changes that; see [Keep sessions longer](#keep-sessions-longer).
- **Size:** the file holds at most 5,000 sessions, whatever `KEI_SESSION_MAP_TTL` says. Above that, kei-proxy drops the ones unused the longest. Sessions known only by a process ID are never saved and do not count toward it: kei-proxy keeps the 100 used most recently in memory. No setting changes these limits.

### Keep sessions longer

A conversation resumed more than 24 hours after its last use gets a new trace session ID. Kei's first answer gives the old one back, so the trace stays whole. With a control plane too old to send that answer, the conversation splits into two traces. To avoid that, or to keep the same ID locally from the start, set `KEI_SESSION_MAP_TTL` for the process that owns the file, usually `kei-proxy serve`, and restart it.

The value is a Go duration such as `168h` for 7 days; days (`7d`) are not accepted. There is no maximum. A value that is not valid, zero or negative is ignored without a warning, and the 24 hours apply. Keep it at `8h` or more: a daemon session can live that long, and its calls can end up in another trace if the entry expires first. This is not `KEI_SESSION_IDLE_TTL`, which is about daemon sessions.

In a terminal:

```sh
KEI_SESSION_MAP_TTL=168h kei-proxy serve
```

For the macOS LaunchAgent from [unix-socket.md](unix-socket.md#install-a-macos-launchagent), add the variable to the plist and load it again. A shell `export` does not reach it:

```sh
PLIST="$HOME/Library/LaunchAgents/com.haikeilabs.kei-proxy-serve.plist"
plutil -replace EnvironmentVariables.KEI_SESSION_MAP_TTL -string 168h "$PLIST"
launchctl bootout "gui/$(id -u)/com.haikeilabs.kei-proxy-serve"
launchctl bootstrap "gui/$(id -u)" "$PLIST"
```

For a systemd unit, add `Environment=KEI_SESSION_MAP_TTL=168h` under `[Service]`, then reload systemd and restart the unit.

For a container, pass the variable, and keep the file on a volume (see [Containers](#containers)):

```sh
docker run -e KEI_SESSION_MAP_TTL=168h -v kei-proxy-state:/var/lib/kei-proxy ... kei-connector-runtime serve
```

### After a restart, or when the file is gone

| What happened | Result |
| --- | --- |
| Clean restart | Every entry that has not expired is loaded, up to the 5,000 used most recently. A resumed harness conversation keeps its trace session ID, with one exception: if Kei put two harness sessions in one trace, only one of them keeps the ID. The other gets a new one, until Kei's next answer about it |
| kei-proxy was killed | The same, but up to five minutes of `last_used` times can be lost, and so can a session added just before the kill |
| A conversation is resumed after its entry expired or was dropped | It gets a new trace session ID. If Kei kept the old one, its first answer gives it back, as described below. The trace splits in two if the control plane is too old to answer |
| First start after an upgrade from a release that kept entries for 30 days | The file is loaded, and older or extra entries are dropped once. To keep 30 days, set `KEI_SESSION_MAP_TTL=720h` before the upgrade, as shown under [Keep sessions longer](#keep-sessions-longer) |
| First start after an upgrade from a release without `minted_here` | Every entry is loaded and keeps its ID. The SDK sessions in the file have no `minted_here`, so a harness session that starts later with the same token gets an ID of its own |
| Return to an earlier release | It reads the file, ignores `minted_here` and removes it at its next write. Entries already dropped do not come back |
| File missing | kei-proxy starts with an empty map |
| File corrupt, or in a version it does not know | kei-proxy starts with an empty map, logs nothing, and replaces the file at its next write. Copy the file first if you want to look into it |
| File deleted while kei-proxy runs | Nothing is lost. The next write puts it back from memory |
| File exists but cannot be read | kei-proxy logs `runtime_session_map_unavailable` and ships audit records without trace session IDs until you fix the file and restart it |
| State directory cannot be created or opened | `serve` logs `runtime_state_dir_unavailable` and exits |

Without its entry, a conversation gets a new trace session ID the next time one of its records ships. If Kei already kept another ID for that conversation, it says so in its answer, and kei-proxy then uses the kept ID for the session the answer is about. A control plane that sends no such answer leaves the conversation with two traces: one before the gap and one after it. No audit record is lost, and records that were already sent are not changed.

An SDK program known only by its token is different. Daemon sessions end when `serve` exits, so the program creates a new one with a new token, and gets a new trace session ID even when the file was kept.

### Containers

A container's own disk goes away when the container is replaced, and `sessions.json` goes with it. Mount a volume at the state directory to keep it:

```sh
docker run -v kei-proxy-state:/var/lib/kei-proxy ... kei-connector-runtime serve
```

- Mount the **directory**, not `sessions.json` alone: a rename cannot replace a file that is itself a mount.
- The image from this repository's `Dockerfile` runs as root, so its state directory is `/var/lib/kei-proxy`. If you run it as another user, set `KEI_RUNTIME_STATE_DIR` to a mounted directory that user can write to.
- Give each running kei-proxy its own volume, and start a new one with an empty volume instead of a copy. A copy, or a backup of `sessions.json` put back later, can offer an ID that a harness session already took over.
- The same directory holds the policy bundle and the audit spool, which can include credentials and records not yet sent. Keep the volume as private as you would a secret.
- Without a volume, records not yet sent are lost with the container. See [Before a machine or container goes away](architecture.md#before-a-machine-or-container-goes-away).

### Which session keeps a shared token

Programs started from the same shell can share one `KEI_SESSION_ID`. kei-proxy never gives two harness sessions that share a token the same trace session ID. The token matters for records that carry nothing else, such as an SDK program's calls. Those go to whichever session holds the token.

An SDK program often runs before the first harness session's records ship, for example when it starts the harness. That harness session then takes over the SDK session with its trace session ID, so both stay in one trace. It does so only if this kei-proxy made the ID itself (`minted_here`) and Kei has not answered with another one. An ID from Kei can already belong to a harness session that this kei-proxy does not know, for example one that uses another state directory. In that case the new harness session gets its own ID.

| Sessions that share the token, in order | Trace session IDs kei-proxy gives | Who holds the token |
| --- | --- | --- |
| SDK only | One | The SDK session |
| SDK, then harness A | One: A takes over the SDK session | Harness A |
| SDK, whose ID came from Kei or has no `minted_here`, then harness A | Two | Harness A takes it from the SDK session |
| Harness A, then SDK | One: the SDK's calls join A | Harness A |
| Harness A, then harness B | Two | Harness A. B does not take it |
| SDK, then harness A, then harness B | Two: A takes over the SDK session, B gets its own | Harness A. B does not take it, also after a restart |

A harness session also gets its own ID if `sessions.json` cannot be written at that moment, or if it is known only by a process ID.

These are the IDs kei-proxy gives before Kei answers. Kei has the final say: it can answer that a session belongs to a trace it already has, and kei-proxy then uses that ID for the session the answer is about. Sessions that share a token can end up in one trace that way.

The first harness session keeps the token until its entry expires. "First" means the first one whose audit record kei-proxy ships, which is not always the first one you started.

### Check it

No kei-proxy command prints the session map, and `kei-proxy status` does not report on it. You can read the file itself; this example uses the root path on Linux and needs `jq`:

```sh
ls -l /var/lib/kei-proxy/sessions.json
jq -r '.sessions[] | [.trace_session_id, .kind, .harness_session_id, .source, .last_used] | @tsv' \
  /var/lib/kei-proxy/sessions.json
```

Do not edit the file while kei-proxy runs: its next write replaces your change.

kei-proxy logs JSON lines to stderr. Three are about this file:

| `msg` | Meaning |
| --- | --- |
| `runtime_session_map_unavailable` | The map could not be opened at startup. `dir` and `error` say where and why |
| `runtime_session_map_trimmed` | Entries were dropped at start: how many had `expired`, how many were `over_limit`, and how many it `kept`. Entries dropped while kei-proxy runs are not logged |
| `runtime_session_map_save_failed` | A regular or shutdown write failed. kei-proxy keeps working from memory and tries again within five minutes, but a restart before a write succeeds loses the changes |

A missing file, or one with no sessions, is normal until the first audit record with a session ships. If it stays that way while records ship, the control plane may not accept trace session IDs yet.
