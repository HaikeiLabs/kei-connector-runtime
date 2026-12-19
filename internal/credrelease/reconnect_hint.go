package credrelease

// safeReconnectHint accepts only known bridge identifiers. Unknown values may
// contain sensitive server data and must not be retained or displayed.
func safeReconnectHint(hint string) string {
	switch hint {
	case "refresh_unavailable", "refresh_rejected", "scope_migration_required", "resource_changed", "max_lifetime_exceeded":
		return hint
	default:
		return ""
	}
}

// ReconnectMessage returns a fixed, safe explanation for a recognized failure.
func ReconnectMessage(reason, hint string) string {
	if reason != ReasonReconnectRequired && reason != ReasonMaxLifetimeExceeded {
		return ""
	}
	var explanation string
	switch safeReconnectHint(hint) {
	case "refresh_unavailable":
		explanation = "The credential expired and refresh is unavailable"
	case "refresh_rejected":
		explanation = "The provider rejected the credential refresh"
	case "scope_migration_required":
		explanation = "The requested permissions changed"
	case "resource_changed":
		explanation = "The connector server changed"
	case "max_lifetime_exceeded":
		explanation = "The connection exceeded its maximum lifetime"
	default:
		return ""
	}
	return explanation + "; reconnect with kei connectors connect CONNECTOR_ID --workspace WORKSPACE."
}

// IsReconnectMessage recognizes only the fixed messages generated above.
func IsReconnectMessage(message string) bool {
	for _, hint := range []string{"refresh_unavailable", "refresh_rejected", "scope_migration_required", "resource_changed", "max_lifetime_exceeded"} {
		if message == ReconnectMessage(ReasonReconnectRequired, hint) {
			return true
		}
	}
	return false
}
