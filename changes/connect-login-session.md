### Added: an opt-in login session that runs a tool call as the signed-in user

With `KEI_LOGIN_SESSIONS` on, `kei-proxy serve` reads the token `kei login`
stored — the OS keychain first, then the CLI's file fallback — and verifies it
against the identity service's published signing keys before opening a session
for that user: the signature (ES256), the issuer, the token type, the audience,
the expiry and the organization must all match, or the session is refused with
a clear reason. The token is treated as a secret and never logged. A login
session now survives a policy-bundle refresh while the user is signed in,
instead of being revoked for having no linked chat identity.

The setting is off by default. With it off, every decision, session and audit
record is exactly as before. An audit record of a login session names the user
with the existing `cli` source. The issuer is set with `KEI_LOGIN_ISSUER`.
