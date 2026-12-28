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
