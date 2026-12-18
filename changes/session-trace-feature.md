### Added: session responses list the socket features the runtime accepts

`PUT /v1/session` and `GET /v1/session` now return `features`. `trace_v1`
means `POST /v1/authorize` and `POST /v1/credentials:release` accept the
optional `trace` object, so an SDK can leave it out for an older runtime, which
refuses the request with `400`. Clients that don't read the field are
unaffected.
