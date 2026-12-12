# Changelog fragments

Add one file here for any user-visible change. Don't edit `CHANGELOG.md`: when
every pull request added to the top of it, each merge put the others in
conflict.

Name the file after your branch or change, such as `quoted-backslashes.md`
(lowercase, ending in `.md`). You don't need the pull request number. Write it
the way it should read in the changelog:

```markdown
### Fixed: one line on what changed

What a user will notice, and anything they must do when they upgrade.
```

The first line must be `### ` and one of `Added`, `Changed`, `Fixed`,
`Removed` or `Security`, then a colon and a title. Start the title with
**Breaking:** if upgrading needs action. A second change in the same pull
request gets its own file.

`go test ./...` checks the format. To run only that check:

```sh
scripts/changelog.sh check
```

At release time `scripts/changelog.sh collect X.Y.Z` moves every fragment into
`CHANGELOG.md` under that version and deletes the files. See
[docs/release.md](../docs/release.md).
