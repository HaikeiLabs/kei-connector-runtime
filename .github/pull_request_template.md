## What changed

<!-- One or two sentences on the change and why. Link the issue it fixes. -->

## How it was tested

<!-- Tests added or changed, and any manual check you ran. -->

## Checklist

- [ ] Tests cover the new behavior, including the failure path.
- [ ] `gofmt -l .` prints nothing; `go build ./...`, `go vet ./...` and `go test -race ./...` pass.
- [ ] Docs and `--help` text match the behavior, and a user-visible change has a fragment in `changes/`.
- [ ] No secrets, tokens, internal hostnames or customer data in code, tests or commit messages.
