### Fixed: a refused `kei-proxy run` records its command

When a credential reference does not match `--connector`, the audit record now
names the program, as it does for every other run. Its arguments stay out of
the plain text.
