### Added: an opt-in login session that runs a tool call as the signed-in user

With `KEI_LOGIN_SESSIONS` on, `kei-proxy serve` reads the token `kei login`
stored — the OS keychain first, then the CLI's file fallback (which it accepts
only when the file is private to the user) — and verifies it against the
identity service's published signing keys before opening a session for that
user: the signature (ES256), the issuer, the token type, the audience, the
expiry and the organization must all match. A session opens only for a user the
workspace lists as a member; a signed-in non-member is told so plainly. The
token is treated as a secret and never logged.

A login session is ended when its token expires, when the user logs out, and
when the user is no longer a workspace member — checked on each decision and
again at the policy-refresh interval. The login address and the identity
service are configured with `KEI_LOGIN_SERVER_URL` and `KEI_LOGIN_ISSUER`; both
must use HTTPS (loopback HTTP is allowed outside production), and the daemon
refuses to start without them when the setting is on.

The setting is off by default. With it off, every decision, session and audit
record is exactly as before. An audit record of a login session names the user
with the existing `cli` source.
