// Package denyhint maps a deny reason_code to the concrete next step a
// developer should take. It is the single source of truth for the "hint"
// field carried next to reason_code on every deny response.
package denyhint

// hints is the stable reason_code -> next-step table. A code absent from the
// table gets no hint, so the response omits the field entirely rather than
// offering a generic or wrong command.
var hints = map[string]string{
	"agent_not_bound_to_connector": "Bind the agent to the connector on the console Connectors page (kei-cli has no bind command).",
	"no_matching_policy":           "Add a policy for this target: kei policy create --group <group> --allow <target> --workspace <workspace>",
	"tool_not_registered":          "Register the harness tools: kei harness sync --harness custom --manifest tools.json",
	"agent_not_assigned":           "Assign an agent to this runtime installation on the console Agents page so the runtime identity has a default agent.",
	"credential_unavailable":       "Connect the provider on the console Connectors page (or deliver the credential) so the runtime can resolve the connector credential.",
	"subject_missing":              "Link the invoking user to this installation on the console Users page so a subject can be resolved.",
	"access_grant_expired":         "The access grant for this call has ended. Ask an admin for a new grant on the console Access grants page.",
	"no_grant_matched":             "No access grant covers this call. Ask an admin for a grant, or add a policy for this source and target.",
	"subject_unlinked":             "Link this identity to the installation: open the enrollment link when the response carries one, or link the user on the console Users page.",
	"preflight_required":           "Register the tool so the active policy bundle lists it (POST /v1/tools:register on the runtime socket, or kei harness sync --harness custom --manifest tools.json), then wait for the next bundle refresh.",
	"operation_plan_invalid":       "The connector tool arguments or resource do not match the active registered plan; re-sync the tool manifest and retry with valid arguments.",
}

// Hint returns the next-step hint for a deny reason_code, or "" when the code
// is unknown.
func Hint(reasonCode string) string {
	return hints[reasonCode]
}

// shellSyntaxHints names each construct by its own token and gives one
// allowed rewrite. The text is static: it never carries command text, a
// snippet or an offset (see docs/unix-socket.md).
var shellSyntaxHints = map[string]string{
	"parameter_expansion":       "Kei does not expand $VAR or ${...}. Write the value literally, for example an absolute path in place of $HOME. The new command must still pass policy.",
	"command_substitution":      "Kei does not run $(...). Run the inner command on its own first, then write its output literally into the next command. The new command must still pass policy.",
	"backtick_substitution":     "Kei does not run `...` backticks. Run the inner command on its own first, then write its output literally into the next command. The new command must still pass policy.",
	"unsupported_redirection":   "Kei accepts only 2>&1 and >, 1> or 2> to /dev/null. Drop the other redirect, or use the tool's own output option, for example sort -o FILE. The new command must still pass policy.",
	"unsupported_grouping":      "Kei does not run unquoted ( ) or { } grouping. If the parentheses are text, quote the argument, for example git commit -m 'feat(x): y', or use git commit -F FILE; otherwise split the group into separate commands.",
	"unsupported_glob":          "Kei does not expand unquoted *, ? or [...] globs. List the files explicitly, or let the tool filter them, for example rg -g '*.ts' PATTERN DIR. The new command must still pass policy.",
	"unsupported_background":    "Kei does not run commands in the background with a trailing &. Drop the & and run the command in the foreground; chain commands with &&. The new command must still pass policy.",
	"tilde_expansion":           "Kei does not expand ~ at the start of a path. Use the absolute path instead, for example /Users/NAME/code in place of ~/code. The new command must still pass policy.",
	"history_expansion":         "Kei does not expand ! history references such as !! or !$. Write the command out in full, and put a literal ! in single quotes, for example 'a!b'. The new command must still pass policy.",
	"shell_comment":             "Kei reads # as a comment only at the start of a word. Put a # that is text in quotes, for example 'a#b', or put a space before a comment's #. The new command must still pass policy.",
	"malformed_quoting":         "Kei could not read a quote or backslash: a quote is not closed, or a backslash ends the line. Close every quote. For alternation use rg 'A|B' or rg -e A -e B in place of \\|. The new command must still pass policy.",
	"control_character":         "Kei accepts a newline only between commands, not tabs, carriage returns or a newline inside quotes. Use spaces, and put multi-line text in a file, for example git commit -F FILE. The new command must still pass policy.",
	"input_too_large":           "The command is longer than Kei's parser limit. Split it into several shorter commands, or move long text into a file the command reads. The new command must still pass policy.",
	"invalid_command_structure": "Kei could not find a complete command, for example an operator (&& || ; |) with no command after it, or too many commands in one line. Give every operator a command on both sides, or split the line.",
	"invalid_input":             "The command is empty or is not valid UTF-8. Send one command as plain UTF-8 text. The new command must still pass policy.",
}

// ShellSyntaxHint returns a static, bounded remediation for a parser category.
// Unknown values are omitted rather than echoed back to the caller.
func ShellSyntaxHint(syntaxCode string) string {
	return shellSyntaxHints[syntaxCode]
}
