### Fixed: the command on Claude Code deny records

When a Claude Code settings rule denies a shell call, the deny record now
names the executable and working directory in `resources_touched`, as the
call's first record does. Before, the deny record left them empty.
