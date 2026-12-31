package connectorruntime

import (
	"flag"
	"fmt"
	"io"
)

// isHelpArg reports whether arg asks for help.
func isHelpArg(arg string) bool {
	return arg == "-h" || arg == "--help" || arg == "help"
}

// commandHelp is the `kei-proxy <command> --help` text for commands that
// dispatch to subcommands or take no flags of their own. Commands built on a
// single flag set (authorize, collector) print their flags instead; see
// flagUsage.
var commandHelp = map[string]string{
	"serve": `Usage: kei-proxy serve

Run the local daemon a harness talks to. It serves sessions, local policy
decisions (POST /v1/authorize), model profiles and tool registration on an
owner-only Unix socket, and runs the policy refresher, audit collector and
heartbeat until SIGINT or SIGTERM. It takes no arguments.

Connector secret locations load from the catalog at session start and refresh
in memory. If the catalog is unavailable before the first load, connectors
that use tenant-stored credentials are unavailable until a refresh succeeds.

The runtime token and control-plane URL come from the environment, or, when
the environment names neither and no token source is set, from the pair in
<home>/.config/kei.yaml that kei setup writes. Only serve reads the file, and
it takes both values from it as a pair. The file must be a regular file the
current user owns with mode 0600, or serve exits with an error.

Environment:
  KEI_RUNTIME_CONTROL_PLANE_URL  Kei gateway URL (required; the environment
                                 wins over kei.yaml)
  KEI_RUNTIME_TOKEN              runtime installation credential (required;
                                 the environment wins over kei.yaml)
  KEI_RUNTIME_TOKEN_SOURCE       openshell: KEI_RUNTIME_TOKEN is an OpenShell
                                 provider placeholder; the socket serves only
                                 its owner's tokenless calls. With it set,
                                 kei.yaml is not read
  KEI_RUNTIME_SOCKET_PATH        Unix socket path (default platform-dependent)
  KEI_PROXY_LISTEN_ADDR          TCP listener address (default 127.0.0.1:8085;
                                 a wider address logs a warning)
  KEI_RUNTIME_STATE_DIR          policy bundle and audit state directory
`,
	"runtime": `Usage: kei-proxy runtime <bootstrap|heartbeat> [flags]

Commands:
  bootstrap   check the installation credential, print the installation's scope
              as JSON and fetch the policy bundle
  heartbeat   report liveness to Kei until stopped (not needed beside serve,
              which sends heartbeats itself)

Run "kei-proxy runtime <command> -h" for flags.
`,
	"policy": `Usage: kei-proxy policy <sync|show> [flags]

Commands:
  sync   fetch, validate and persist the installation's policy bundle
  show   print the persisted policy bundle's version and enforcement state
`,
	"credential": `Usage: kei-proxy credential sync [flags]

Commands:
  sync   process pending connector credential deliveries from Kei, write them
         to the configured secret store (KEI_SECRETS_BACKEND) and acknowledge
         them

Exits 0 on success and 1 when the sync fails, including when a delivery
cannot be processed or the configured secret store cannot be reached; exits
2 on usage errors.

Run "kei-proxy credential sync -h" for flags.
`,
	"identity": `Usage: kei-proxy identity <link|status> [flags]

Commands:
  link     start a platform identity claim and print its claim URL as JSON; the
           URL is a bearer secret, so deliver it privately to the user
  status   print whether a platform user is linked to this installation

Run "kei-proxy identity <command> -h" for flags.
`,
	"hook": `Usage: kei-proxy hook <claude|codex|opencode|cursor|pi> --harness <agent-id>

Record one harness tool call, read as JSON on stdin, as a report-only audit
event. The hook never blocks the harness: it always exits 0. The harness
configuration that "kei harness sync" writes calls it for you.
`,
	"model": `Usage: kei-proxy model <profile|profiles|invoke> [flags]

Commands:
  profile    print the assigned model profile and its secret_ref as JSON
             (--agent-id, --profile-id); until the next minor release it
             also prints the deprecated api_key unless --metadata-only or
             KEI_PROXY_MODEL_CREDENTIAL_IN_LISTINGS=false
  profiles   list the active model profile assignments, without credentials
             (--agent-id)
  invoke     read a JSON request on stdin and call the assigned model
`,
	"run": `Usage: kei-proxy run [--connector <id>] [--session <id>] -- <command> [args...]

Run a child process with connector credentials in its environment. Output
that contains a released credential is redacted. With
KEI_CREDENTIAL_RELEASE=identity, the serve daemon resolves the credentials
from the session (--session, default $KEI_SESSION_ID) and starts the child.
`,
	"spawn": `Usage: kei-proxy spawn -- <command> [args...]

Start a local child without connector credential resolution or run audit.
When the serve daemon confirms an active Pi run, propagate correlation through
an opaque, short-lived, one-use context handle. Missing or invalid context
leaves the child unlinked and does not prevent it from running.
`,
	"harness": `Usage: kei-proxy harness tools sync

Discover tools from every installed harness kind and sync their metadata to
Kei.
`,
	"telemetry": `Usage: kei-proxy telemetry [--json]

Read the daemon's first-party event eligibility and delivery status, including
content-free Pi run-span lifecycle and export counters, over the owner-only Unix
socket. This command sends no event and does not read the runtime credential.
`,
}

// flagUsage gives a flag set a usage line in the same shape as commandHelp.
func flagUsage(fs *flag.FlagSet, line string) {
	fs.Usage = func() {
		out := fs.Output()
		fmt.Fprintf(out, "Usage: %s\n\nFlags:\n", line)
		fs.PrintDefaults()
	}
}

// printCommandHelp writes command's help to w and reports whether command has
// help text.
func printCommandHelp(w io.Writer, command string) bool {
	text, ok := commandHelp[command]
	if ok {
		fmt.Fprint(w, text)
	}
	return ok
}
