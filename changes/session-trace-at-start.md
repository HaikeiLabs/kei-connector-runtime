### Fixed: a harness spawned right after serve starts joins its parent

`GET /v1/session` returns the trace position an SDK hands to a harness it
spawns. A session that asked before the control plane had answered `kei-proxy
serve` got none, so the harness was filed under a trace session of its own. The
request now waits for that first answer, for at most 2 seconds. It does not wait
when the control plane is down.
