### Fixed: Agentware run IDs are accepted on the socket

`POST /v1/authorize` and `POST /v1/credentials:release` accept the optional
`trace` object that newer Agentware SDKs send (`agent_run_id`,
`parent_agent_run_id`, `linkage`). Before, the runtime answered `400` and the
SDK denied the call. The audit record now carries the SDK's run and its parent
with `linkage` `sdk`, in the daemon's trace session, so delegated runs form a
tree. A malformed `trace` is refused with a `400` that names the field; requests
without `trace` work as before.
