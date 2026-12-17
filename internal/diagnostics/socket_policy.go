package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
)

// FirstPartyEnabledFromSocket reads the daemon's cached control-plane policy.
// It never contacts the control plane; an absent daemon or malformed/stale
// response leaves optional diagnostics disabled at the caller.
func FirstPartyEnabledFromSocket(ctx context.Context, socketPath, runtimeToken string) (bool, error) {
	if socketPath == "" || runtimeToken == "" {
		return false, errors.New("runtime diagnostics policy unavailable")
	}
	client := &http.Client{
		Timeout: 250 * time.Millisecond,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 150 * time.Millisecond}).DialContext(ctx, "unix", socketPath)
		}},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://unix/v1/diagnostics/config", nil)
	if err != nil {
		return false, errors.New("runtime diagnostics policy unavailable")
	}
	runtimetoken.SetSocketAuthorization(req, runtimeToken)
	response, err := client.Do(req)
	if err != nil {
		return false, errors.New("runtime diagnostics policy unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return false, errors.New("runtime diagnostics policy unavailable")
	}
	var policy struct {
		Enabled *bool `json:"first_party_diagnostics_enabled"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4096)).Decode(&policy); err != nil || policy.Enabled == nil {
		return false, errors.New("runtime diagnostics policy unavailable")
	}
	return *policy.Enabled, nil
}
