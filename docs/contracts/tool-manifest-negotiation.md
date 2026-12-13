# Runtime tool-manifest protocol negotiation

`PUT /api/v1/runtime/tools` uses explicit negotiation headers in addition to
the schema-tagged JSON body. Runtime bootstrap and the authenticated local
socket route `POST /v1/tools:register` share the same parser and catalog sync
client. The socket route returns the catalog's `added`, `updated`, `removed`,
and `unchanged` counts; it uses the runtime installation credential and never
reads or writes a manifest file.

Send `kei.tool-manifest/v4`. v2 and v3 were sunset on 2026-12-11; see
[how to move an older manifest](../tool-manifest-v3.md). The runtime decodes
v4 strictly. Connector routes must include a valid bounded operation plan.
Harness-executor routes must omit plans and connector-only fields. The runtime
validates plans with the same closed plan profile it uses for policy-bundle
decisions. Registration is metadata only and does not grant policy access.

- The request `Accept` is `application/json` (for the sync counts) plus
  `application/vnd.kei.tool-manifest.v4+json`.
- The requested media type and the JSON `schema` must match. A mismatch is
  rejected before writes.
- The catalog lists the versions it supports in
  `X-Kei-Supported-Tool-Manifest-Schemas` and, after a successful sync, names
  the selected schema in `X-Kei-Tool-Manifest-Schema`. The runtime requires
  both to say v4. If either is missing or different, the sync fails closed.
- `sync_mode` may be omitted, `replace` (the default) or `merge`. `replace`
  removes every tool this installation registered that is not in the manifest.
  `merge` never removes a tool.

Negotiation happens only at bootstrap or explicit tool registration, never per
tool decision. Unsupported or invalid manifests never mutate the catalog's
installation tool set. A non-2xx bootstrap sync is logged and remains
non-fatal to runtime startup; for a catalog 400, the surfaced error includes
the catalog message (or a trimmed body capped at 500 bytes).
