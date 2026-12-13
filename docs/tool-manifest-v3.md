# Move a v2 or v3 tool manifest to v4

`kei.tool-manifest/v2` and `kei.tool-manifest/v3` were sunset on 2026-12-11.
Send `kei.tool-manifest/v4`. See
[Tool manifest v4](tool-manifest-v4.md).

1. Set `schema` to `kei.tool-manifest/v4`.
2. From v2 only: give every tool a `service` and a `route`, and set
   `operation_class` to `read` or `write`.
3. For each `harness_executor` tool, remove `required_capabilities` and
   `resource_types` if they are there. Do not add a `plan`.
4. For each `connector_binding` tool, add a `plan`. v4 rejects a connector
   tool without one. Keep `resource_types` only if an operation in the plan
   names a resource.
5. Choose `sync_mode`. v2 and v3 always replaced the whole set, and v4 does
   the same if you leave the field out: every tool this installation
   registered that is not in the file is removed. Set `"sync_mode": "merge"`
   to keep them.
6. If you call the API yourself, send
   `Accept: application/vnd.kei.tool-manifest.v4+json`.

## What kei-proxy does with a v3 file

kei-proxy releases newer than proxy-v0.16.2 send only v4 to Kei. They convert
a v3 manifest first and log a deprecation warning. They cannot convert a v3
`connector_binding` tool, because v3 has no `plan`, so they reject the whole
manifest. Do not rely on the conversion: send v4.
