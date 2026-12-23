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
