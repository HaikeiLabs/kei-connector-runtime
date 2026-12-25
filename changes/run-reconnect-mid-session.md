### Fixed: `kei-proxy run` works after you connect an account during a session

With `KEI_CREDENTIAL_RELEASE=identity`, `kei-proxy run` kept denying a command
after you connected, or reconnected, the account it needed, until the session's
credentials were loaded again. It now checks once more before it denies, so the
next run works. While the account is still not connected, each denied run makes
one request to the identity service.
