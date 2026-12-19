package credrelease

import (
	"strings"

	"github.com/google/uuid"
)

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
func ReconnectMessage(reason, hint, connectorID string) string {
	return ReconnectMessageForAccount(reason, hint, connectorID, "per_user")
}

// ReconnectMessageForAccount returns guidance only for a known account model.
func ReconnectMessageForAccount(reason, hint, connectorID, accountModel string) string {
	if accountModel != "per_user" && accountModel != "shared" {
		return ""
	}
	if reason != ReasonReconnectRequired && reason != ReasonMaxLifetimeExceeded {
		return ""
	}
	var explanation string
	switch safeReconnectHint(hint) {
	case "refresh_unavailable":
		explanation = "Your access expired, and Kei has no permission to renew it."
	case "refresh_rejected":
		explanation = "The provider refused to renew your access."
	case "scope_migration_required":
		explanation = "This connector now needs different permissions."
	case "resource_changed":
		explanation = "This connector now points to a different server."
	case "max_lifetime_exceeded":
		explanation = "This connection reached its time limit."
	default:
		return ""
	}
	if accountModel == "shared" {
		switch hint {
		case "refresh_unavailable":
			explanation = "The shared account's access expired, and Kei has no permission to renew it."
		case "refresh_rejected":
			explanation = "The shared account's access could not be renewed because the provider refused."
		}
	}
	connector := "<id>"
	if validID(connectorID) {
		connector = connectorID
	}
	if accountModel == "shared" {
		return explanation + " To reconnect, an organization administrator must run: kei connectors reconnect " + connector + ` --workspace "<workspace name>"`
	}
	return explanation + " To reconnect, run: kei connectors connect " + connector + ` --workspace "<workspace name>"`
}

func validID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && strings.EqualFold(value, id.String())
}
