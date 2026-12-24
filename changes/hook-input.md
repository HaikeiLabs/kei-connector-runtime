### Fixed: harness hooks handle large and unreadable input

Harness hooks read their input as a stream, with bounded memory. If the
arguments are over 4 MiB or cannot be read in full, the audit record has the
harness, the phase, the tool (or `unknown`) and a digest of the raw bytes, but
no encrypted arguments.

`args_status` says why a record's arguments are incomplete: `input_unreadable`,
`input_too_large` or `ciphertext_too_large`. It is sent to a control plane that
advertises `args_status_v1`. Any other one gets the record without it.

Names and IDs that the control plane cannot store are changed before a record is
sent. They keep their start and end in `[changed:<hash>]`, and so does a name
that already ends like that.

When Claude Code's session ends, an open call is recorded as `unknown` instead
of `deny` if an event came in that may have said how the call ended, or if the
call's own input did not say which call it is.

A hook stops reading after 1.5 seconds, also when the harness stops writing
without closing the input, and records what it has read.
