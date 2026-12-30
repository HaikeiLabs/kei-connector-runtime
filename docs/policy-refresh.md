# Policy bundle refresh and refresh failures

`kei-proxy serve` and `kei-proxy runtime heartbeat` run a policy refresher.
It fetches `GET /api/v1/runtime/policy-bundles/current` from the control plane
and keeps the bundle in `KEI_RUNTIME_STATE_DIR/policy/` current. This page
explains what the runtime does when a refresh fails, what it logs, how the
stored bundle ages, and how to read `policy/state.json`. For bundle
validation and evaluation, see [policy-bundles.md](policy-bundles.md).

## What the runtime requests

Every fetch sends `Accept: application/vnd.kei.policy-bundle.v2+json`. The
runtime no longer asks for v1, and there is no opt-in variable. When the
runtime holds an active bundle it also sends `If-None-Match` with the
bundle's digest. `serve`, `runtime heartbeat`, `runtime bootstrap` and
`policy sync` all fetch this way. A v1 bundle on disk is unsupported and is
not used as a fallback. To bypass catalog
reuse and request issuance immediately, run `kei-proxy policy sync --force`.
This uses `POST /api/v1/runtime/policy-bundles/current:refresh` with the same
installation runtime token; identity and scope are derived from that token,
never from command arguments. A forced refresh fails if the catalog cannot
issue a new bundle; it will not report the old bundle as a successful refresh.

The refresher polls at the bundle's `refresh.poll_interval_seconds` (the
catalog sends 60), clamped to 30–300 seconds with ±10% jitter. When no bundle
is active it polls every 60 seconds.

A runtime without a valid bundle denies every call. So while the state is
neither `active` nor `stale_but_valid` and the bundle request gets a `429`,
`502`, `503` or `504`, the refresher asks again sooner: after about 2, 4, 8, 16
and 32 seconds, each time random between half and one and a half times that
value, so that runtimes that start together do not come back together. After
that it asks every 60 seconds with the normal ±10% jitter; the interval in an
expired bundle no longer counts. If the answer has a `Retry-After`, the
refresher waits at least that long, up to 5 minutes, plus a random part of at
most 32 seconds. These repeats do not ask for the identity again within 30
seconds. When a repeat without it brings a bundle, the refresher asks for the
identity right after, so that its list of agents is current. If that request
fails, the old list stays until the next poll. With a valid bundle, also a stale
one, or after any other answer, it waits for the normal interval and does not
use `Retry-After`. If the bundle expires during a wait, that wait stays as it
is; the next refused request is the first to be repeated sooner.

Each poll first asks for the runtime's identity (`whoami`). If the control
plane does not answer that request after a start, the refresher tries again
after 2, 4, 8, 16 and 32 seconds (±10%), and then at the normal interval. After
the first answer, a failed request waits for the normal interval.

## Responses

| Response | What the runtime does | Log line (warn) |
|---|---|---|
| `200` | Validates the candidate (ETag digest, content type, schema, audience, version) and activates it. A rejected candidate never replaces the active bundle. | None on success |
| `304` | Confirms the ETag and version header against the active bundle, then records a successful refresh (`last_success`). | None |
| `409` | Records a failed check (`reason_code: refresh_failed`). The stored bundle is kept and nothing else changes. | `policy bundle not ready (409); the active bundle stays until it expires`, on every poll |
| `401`, `403` | Records a failed check. The stored bundle is kept and the error goes to the refresher. | `policy bundle authorization denied`, then the refresher's failure line |
| Other status (for example `5xx`) | Records a failed check. The stored bundle is kept. Without a valid bundle, a `429`, `502`, `503` or `504` is retried sooner, see above. | `policy bundle fetch failed`, then the refresher's failure line |
| Network or TLS error | Records a failed check. The stored bundle is kept. | The refresher's failure line only |

A `401` or `403` from the bundle endpoint alone does not revoke the runtime.
Revocation comes from the identity (`whoami`) or heartbeat call receiving
`401`/`403`. That sets the state to `revoked`, deletes `bundle.json`, and
denies every call with `installation_revoked`.

### Log fields

The `409`, `401`/`403` and other-status lines carry:

| Field | Value |
|---|---|
| `http_status` | The response status. |
| `reason` | The response's `reason` (for a `409`, always `policy_bundle_not_ready`). Omitted when empty. |
| `detail` | The response's `detail`, capped at 256 characters with `...` appended. If the body is not JSON, the raw body text with newlines removed is used. Omitted when empty. |
| `bundle_version_requested` | Always `v2`. |

The runtime reads at most 4 KiB of an error body. The catalog's `409`
`subject` field is not logged.

The refresher's own line, `policy bundle refresh failed; the active bundle
stays until it expires`, carries `error`, the fields above when they are
available, and `state_transition` (`<before>-><after>`) when the stored
state changed during the attempt. It is rate limited: it is logged on the
first failure, on any state transition, and then on every 10th consecutive
failed poll. A successful poll resets the count.

A `409` is not rate limited. The refresher counts it as a completed poll,
so its warn line appears on every poll, about once a minute.

### Why the catalog returns 409

`detail` names the condition. The table below lists each one.

| `detail` | Meaning |
|---|---|
| `no_assigned_agents` | The runtime installation has no assigned agents. |
| `group_edge_out_of_scope` | A workspace group contains a group from another organization or workspace. |
| `typed_tool_route_invalid` | A routed tool registration has unreadable route or resource-type metadata. |
| `typed_tool_route_missing` | A routed tool registration has a null route. |
| `v2_tool_catalog_not_ready` | A tool registration fails v2 route validation. |
| `v2_policy_not_ready` | A policy in scope cannot be compiled into a v2 check. |
| `binding_projection_incomplete` | A tool, connector or binding was left out of the bindings projection. |
| `identity_snapshot_not_ready` | The catalog could not build the subject snapshot from the identity service. |

## How the stored bundle ages

A failed refresh never replaces or deletes the active bundle. The bundle
ages on its own clock:

- **`active`:** the bundle validates and the last successful refresh is no
  older than `refresh.stale_after_seconds` (the catalog sends 300).
- **`stale_but_valid`:** the last successful refresh is older than
  `refresh.stale_after_seconds`. The bundle is still valid and continues to
  decide authorization calls. This state describes refresh age; it does not
  mean that a v2 subject snapshot has exceeded `max_cache_seconds`.
- **`expired`:** the time is at or past `not_after` (`expires_at` in
  `state.json`). The state stays `expired` until a new bundle is activated.

Other states: `cold` (no bundle yet), `invalid` (the stored bundle failed
revalidation), `unsupported` (unsupported schema) and `revoked`.

### What a v2 runtime does when refreshes fail

For a v2 bundle, `subject_resolution.max_cache_seconds` does not set a local
snapshot-age limit. The runtime trusts the snapshot for the lifetime of the
bundle. Under current catalog settings, `not_after` is 12 hours after
`issued_at`.

During a sustained `409`, each poll records `reason_code: refresh_failed` and
leaves the held bundle and its `last_success` unchanged. The 409 warning is
written on every poll. If refreshes remain unsuccessful past
`refresh.stale_after_seconds`, the reported bundle state changes from
`active` to `stale_but_valid`; authorization decisions still use that bundle.
When the bundle reaches `not_after`, it becomes `expired` and decisions deny
with `policy_bundle_expired`. A later successful refresh replaces or confirms
the bundle and clears the refresh failure.

When the control plane is unreachable, a network or TLS error likewise records
a failed check and keeps the bundle. Its failure log is rate limited. The
bundle moves to `stale_but_valid` after `stale_after_seconds` and remains usable
for authorization until `not_after`; after expiry, the runtime denies.

This holds for a runtime that keeps running. A runtime that starts while the
control plane is unreachable does not know its assigned agent. It denies tool
calls with `agent_not_assigned` until the control plane answers, also when the
bundle on disk is still valid.

`subject_snapshot_stale` remains possible when the snapshot is not usable for
reasons other than its age, such as a missing v2 snapshot or an `issued_at`
too far ahead of the runtime clock. The store and v2 evaluators deny such a
snapshot, and PDP session reconciliation revokes linked sessions. Also, the
subject-token endpoint requires an `active` bundle, so it can return
`subject_snapshot_stale` once refresh age changes the state to
`stale_but_valid`, even though authorization decisions can still use that
bundle.

One-shot `kei-proxy authorize` does not evaluate v2 bundles itself. With a v2
bundle stored it asks the running `kei-proxy serve` to decide (pass
`--session` or set `KEI_SESSION_ID`) and exits `2` when no daemon answers.

### Expiry fails closed

At `not_after`, every decision path denies with `reason_code:
policy_bundle_expired` and `deny_source: runtime_state` (one-shot
`authorize` returns the same reason code). There is no fallback to an older
bundle and no built-in allow. A missing, invalid, unsupported or revoked
bundle denies the same way, with `policy_bundle_missing`,
`policy_bundle_invalid`, `policy_bundle_unsupported` or
`installation_revoked`.

## Reading `state.json`

`state.json` lives in the `policy/` directory of `KEI_RUNTIME_STATE_DIR`. On
macOS that is `~/Library/Application Support/kei-proxy/policy/state.json`;
see the README for the Linux defaults. The file is mode `0600` and holds
metadata only. The bundle itself is `bundle.json` next to it.

```json
{
  "highest_bundle_version": 42,
  "policy_revision": 17,
  "audience": {
    "installation_id": "00000000-0000-0000-0000-000000000000",
    "org_id": "00000000-0000-0000-0000-000000000000",
    "workspace_id": "00000000-0000-0000-0000-000000000000"
  },
  "bundle_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  "accepted_at": "2026-01-01T12:00:00Z",
  "expires_at": "2026-01-01T13:00:00Z",
  "reason_code": "refresh_failed",
  "last_check": "2026-01-01T12:05:00Z",
  "last_success": "2026-01-01T12:00:00Z",
  "state": "stale_but_valid"
}
```

| Field | Meaning |
|---|---|
| `highest_bundle_version` | Version of the active bundle. It is also the rollback watermark for this audience. |
| `policy_revision` | The catalog policy revision the bundle was built from. |
| `audience` | Installation, org and workspace the bundle is bound to. |
| `bundle_digest` | `sha256:` digest of `bundle.json`, sent as `If-None-Match`. |
| `accepted_at` | When the runtime activated the bundle. |
| `expires_at` | The bundle's `not_after`. Decisions deny from this time. |
| `reason_code` | The last problem recorded: `refresh_failed` after a `409`, `401`/`403` or other error status; `integrity_rejected` or `schema_unsupported` after a rejected candidate; `runtime_revoked`. Cleared by a successful refresh. |
| `last_check` | The last refresh attempt that failed or returned `200`/`304`. |
| `last_success` | The last `200` or `304`. `stale_after_seconds` is measured from here. |
| `state` | The state last written by a check or refresh. |

`state` on disk is only rewritten when the runtime checks or refreshes, so
it can lag. `kei-proxy policy show`, or `GET /v1/policy-bundle/status` on
the authenticated `serve` socket, revalidates the bundle and recomputes
`expired` and the `stale_after_seconds` window. It reports refresh age; it
does not apply the v2 subject-snapshot usability check. Both also report
`bundle_schema`, `not_after`, `poll_interval_seconds` and
`stale_after_seconds`. Neither includes policies, subjects or credentials.

A `reason_code` of `refresh_failed` with an advancing `last_check` and a
fixed `last_success` means refreshes are being refused. Check the warn log
for `http_status` and `detail`. A `409` names the catalog condition above.
