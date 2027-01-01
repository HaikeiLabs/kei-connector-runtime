### Fixed: link spawned harness spans without passing the runtime token

`kei-proxy spawn` now uses the owner-only Unix socket for process-span context
without requiring or sending the runtime token. Active-parent validation and
one-use handles remain in place; the routes are not available over TCP.
