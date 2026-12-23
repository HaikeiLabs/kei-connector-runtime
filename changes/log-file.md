### Added: kei-proxy can write and rotate its own log file

Set `KEI_LOG_FILE` to an absolute path, and `kei-proxy serve`,
`kei-proxy runtime heartbeat` and `kei-proxy collector --poll` log to that file
instead of stderr. They keep three files of at most 5 MiB. Give each process its
own path. If the file cannot be used, the process logs to stderr as before.

Without the setting nothing changes.
