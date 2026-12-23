### Fixed: an answer about an SDK session no longer moves a harness session

When an SDK session and a harness session shared one `KEI_SESSION_ID`, the
control plane's answer to an SDK decision could also change the harness
session's trace session ID. If the harness session's own first record then had
to be sent again, it was filed under another harness session. A harness session
now changes its trace session ID and runs only on answers to its own records.
