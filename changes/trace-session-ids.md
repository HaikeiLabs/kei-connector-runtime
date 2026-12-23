### Added: trace session IDs on audit records

`kei-proxy serve` now keeps a trace session map in `<state>/sessions.json`
(mode 0600) and stamps decision and harness tool records with a `trace`
object (trace session ID and root agent run ID, UUIDv7) and a hashed
`session_ref`, so a conversation's records can be joined across resumes and
restarts. Entries expire after `KEI_SESSION_MAP_TTL` without use (default
`168h`, 7 days). The fields are sent only to a catalog that advertises
`trace_ref_v1`; older catalogs get the same records as before. The raw
`KEI_SESSION_ID` token is never written to the map or sent.
