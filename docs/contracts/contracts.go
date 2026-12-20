// Package contracts publishes the wire contracts this repository ships under
// docs/contracts and embeds them for runtime enforcement. The files under
// docs/contracts are the single source of truth; the embedded bytes are what
// the code reads, so a contract change is one edit that reviewers see.
package contracts

import _ "embed"

// DiagnosticsAllowlist embeds docs/contracts/diagnostics_allowlist.json: the
// exact resource and record attribute keys and event names the first-party
// diagnostics exporter may send.
//
//go:embed diagnostics_allowlist.json
var DiagnosticsAllowlist []byte
