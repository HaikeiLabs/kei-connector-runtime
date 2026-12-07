# Running kei-proxy in an OpenShell sandbox

An [OpenShell](https://github.com/ai-openshell/openshell) provider keeps the
runtime token out of the sandbox. The sandbox gets a placeholder in
`KEI_RUNTIME_TOKEN`, and OpenShell's proxy swaps in the real token in the
`Authorization` header of requests to the provider's endpoint. Kei still
receives the real `kh_live_` token.

```sh
KEI_RUNTIME_TOKEN_SOURCE=openshell
KEI_RUNTIME_CONTROL_PLANE_URL=https://...   # the provider profile's endpoint
# KEI_RUNTIME_TOKEN is set by OpenShell
kei-proxy serve
```

| `KEI_RUNTIME_TOKEN_SOURCE` | `KEI_RUNTIME_TOKEN` must be |
|---|---|
| unset (default) | a real `kh_live_` token; a placeholder is refused as before |
| `openshell` | an OpenShell placeholder; a real token is refused |
| anything else | refused |

With the setting on, every command that can use the token checks it and the
control-plane URL before it sends anything.

The accepted placeholder forms are the ones OpenShell v0.1.11 issues for the
variable `KEI_RUNTIME_TOKEN` (`crates/openshell-core/src/secrets.rs`):

- `openshell:resolve:env:v<revision>_KEI_RUNTIME_TOKEN`
- `openshell:resolve:env:s<64 lowercase hex digits>_KEI_RUNTIME_TOKEN`
  (a stable handle)
- `openshell:resolve:env:KEI_RUNTIME_TOKEN` (revision 0)

## Who the socket serves

A placeholder is not a secret, so it never authenticates a caller.

- The Unix socket accepts only connections from the uid that runs kei-proxy. The
  operating system reports the peer's uid (`SO_PEERCRED` on Linux,
  `LOCAL_PEERCRED` on macOS). A connection from another uid, root included, or
  one whose peer cannot be checked, is closed. The socket's mode is still `0600`.
- Only the routes that are tokenless today are served: `POST /v1/authorize`,
  `POST /v1/credentials:release` (with `KEI_CREDENTIAL_RELEASE=identity`) and
  `POST /v1/mcp-manifests:sync`, plus `/healthz` and `/readyz`. The owner session
  (`KEI_TOKENLESS_OWNER_SESSION`) defaults to on in this mode.
- Every token-only route answers `401`: sessions, subject tokens,
  `commands:run`, `tools:register`, `model-config`, `model-profiles`, `models`,
  `agent-config` and the bundle status.
- The TCP listener answers `401` on its token routes and gains no route.

The uid check does not separate processes that share a uid. OpenShell runs the
whole workload as one uid, so any process in the sandbox can make the owner's
tokenless calls. Policy still decides each one.

## Where the token goes

The placeholder is sent only in the `Authorization` header of requests to
`KEI_RUNTIME_CONTROL_PLANE_URL`. Requests that carry it never follow a redirect.

| Use | With a placeholder |
|---|---|
| Identity, heartbeat, sync-key registration, tool sync, identity link and status | Works |
| Policy bundle sync and refresh | Works |
| Model profiles (`serve` and `kei-proxy model ...`) | Works |
| Audit collector: decision, lifecycle and harness events | Works. `collector --control-plane-url` is refused |
| Audit encryption recipients (`serve`, `hook`) | Works. Digests use a key Kei returns, not the token |
| `credential sync`: claim, acknowledge, credential locations | Works. The envelope key is the X25519 sync key, not the token |
| Credential release | Works. `KEI_CREDENTIAL_RELEASE_URL` must be unset or the control plane |
| MCP manifest sync | Works |
| Socket bearer comparison | Never matches |
| `kei-proxy authorize` and `hook` calling the daemon | No `Authorization` header. `authorize` uses the owner session; a named session is refused. `hook` finds no session subject |
| `kei-proxy run` | Refused. Legacy `run` must send the token in a request body, and identity `run` needs a token-only socket route |
| Children of `serve` and `hook` (`kei harness sync`, `codex`) | Do not inherit `KEI_RUNTIME_TOKEN` |
| Session credential cache key | Hashes the subject's token, not the runtime token |

Nothing signs with, derives a key from, stores or logs the runtime token.

## Control-plane endpoints

Every Kei endpoint kei-proxy can call. A provider profile needs these and no
others. Query strings are not part of the path.

| Method | Path | Used by |
|---|---|---|
| GET | `/api/v1/runtime/whoami` | `serve`, `runtime`, `policy sync`, `credential sync`, `authorize` |
| POST | `/api/v1/runtime:heartbeat` | `serve`, `runtime`, `authorize` |
| PUT | `/api/v1/runtime/credential-sync-keys` | `runtime`, with a credential store configured |
| PUT | `/api/v1/runtime/tools` | `runtime bootstrap`, `harness tools sync`, `POST /v1/tools:register` |
| GET | `/api/v1/runtime/policy-bundles/current` | `serve`, `runtime`, `policy sync` |
| POST | `/api/v1/runtime/policy-bundles/current:refresh` | `policy sync --force` |
| GET | `/api/v1/runtime/model-profiles` | `model profiles`, `GET /v1/model-profiles` |
| GET | `/api/v1/runtime/model-profiles/assigned` | `serve`, `model` |
| GET | `/api/v1/runtime/model-profiles/{profile}` | `model`, `GET /v1/model-config` |
| POST | `/api/v1/runtime/credential-delivery:claim` | `credential sync` |
| POST | `/api/v1/runtime/credential-delivery:ack` | `credential sync` |
| GET | `/api/v1/runtime/connector-credential-locations` | `serve`, `credential sync`, legacy `run` |
| GET | `/api/v1/runtime/audit-encryption-recipients` | `serve`, `hook`, `run` |
| POST | `/api/v1/runtime/audit:flush` | `serve`, `collector` |
| POST | `/api/v1/runtime/audit/lifecycle:flush` | `serve`, `collector` |
| POST | `/api/v1/runtime/harness-tool-events:batchCreate` | `serve`, `collector` |
| POST | `/api/v1/runtime/chat-identity-claims` | `identity link` |
| POST | `/api/v1/runtime/chat-identity-statuses:resolve` | `identity status` |
| POST | `/api/v1/connectorCredentials:resolve` | `serve`, with `KEI_CREDENTIAL_RELEASE=identity` |
| POST | `/api/v1/connectorCredentials/{connector}:resolve` | `serve`, with `KEI_CREDENTIAL_RELEASE=identity` |
| POST | `/api/v1/organizations/{org}/workspaces/{workspace}/data-connectors/{connector}/tool-manifests` | `POST /v1/mcp-manifests:sync` |

Legacy `kei-proxy run` also calls these two. It is refused with a placeholder,
so an OpenShell profile does not need them:

| Method | Path |
|---|---|
| POST | `/api/v1/data-connectors/invoke` |
| GET | `/api/v1/runtime/credential-bindings/{user}/services/{service}` |

The code also has clients for `POST /api/v1/runtime/subject-attributes:resolve`
and `GET /api/v1/runtime/model-profiles/default` that no command calls.
