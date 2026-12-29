### Added: `kei-proxy serve` reads the runtime token and server address from kei.yaml

`kei setup` and `kei connect` save the runtime token and control-plane URL in
`~/.config/kei.yaml`; `kei-proxy serve` now reads that pair from the file when
its environment has neither value and no `KEI_RUNTIME_TOKEN_SOURCE`, so a local
LaunchAgent or terminal needs no second copy of the token. The environment
still wins, and servers and containers keep the environment route. The file
must be a regular file owned by the current user with mode 0600 and hold both
values; otherwise serve exits with an error that names the file and the fix.
No other command reads the file.
