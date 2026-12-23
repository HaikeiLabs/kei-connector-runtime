### Fixed: audit records of a newer release are kept

After a rollback, the audit queue can hold records with an `event_class` that the
running release does not know. The collector now keeps them in `<queue>.unsent`
with the reason `unknown_class`, instead of only logging their number, and
`collector --drain` reports them.
