### Added: report a session that is blocked on a connector login (proof of concept)

Set `KEI_SESSION_BLOCK_ALERTS=true` on `kei-proxy serve` to tell the control
plane when a session needs its user to connect, or reconnect, a connector they
sign in to themselves. The control plane can then alert that user. It is off by
default and needs a control plane with the `session-blocks` endpoint. Reports
are sent in the background, at most once every 15 minutes per user and
connector until the login works again, and never change a decision. They carry no command, argument or
token.
