package runtime

import (
	"github.com/HaikeiLabs/kei-connector-runtime/internal/connector/invoke"
	"time"
)

type ConnectorCredentialLocation = invoke.CredentialLocation
type ConnectorCredentialLocationsClient = invoke.ConnectorCredentialLocationsClient

func NewConnectorCredentialLocationsClient(baseURL, token string, timeout time.Duration) *ConnectorCredentialLocationsClient {
	return invoke.NewConnectorCredentialLocationsClient(baseURL, token, timeout)
}
