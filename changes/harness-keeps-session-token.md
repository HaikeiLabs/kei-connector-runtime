### Fixed: a harness session keeps its token and trace ID beside an SDK session

When an SDK session and a harness session shared one `KEI_SESSION_ID`, the
harness session could lose the token to the next harness session started from
the same shell, and get a new trace session ID after `kei-proxy` restarted.
It now keeps both. An existing `sessions.json` still loads and needs no
change; a session already affected may be stamped one new trace ID after the
upgrade, until the catalog answers with the one it kept.
