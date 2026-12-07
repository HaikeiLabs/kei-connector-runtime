package invoke

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/internal/runtimetoken"
)

// ConnectorCredentialLocation is a location, never a credential value.
type ConnectorCredentialLocation = CredentialLocation

type ConnectorCredentialLocationsClient struct {
	baseURL, token string
	client         *http.Client
}

func NewConnectorCredentialLocationsClient(baseURL, token string, timeout time.Duration) *ConnectorCredentialLocationsClient {
	return &ConnectorCredentialLocationsClient{strings.TrimRight(baseURL, "/"), token, runtimetoken.NewHTTPClient(timeout)}
}

// List reads a complete snapshot. A 304 is returned as unchanged.
func (c *ConnectorCredentialLocationsClient) List(ctx context.Context, etag string) ([]ConnectorCredentialLocation, string, bool, error) {
	var rows []ConnectorCredentialLocation
	page, resultTag := "", ""
	seen := map[string]bool{}
	for {
		endpoint := c.baseURL + "/api/v1/runtime/connector-credential-locations"
		if page != "" {
			endpoint += "?page_token=" + url.QueryEscape(page)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, "", false, errors.New("connector location request failed")
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		if page == "" && etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, "", false, errors.New("connector location request failed")
		}
		if resp.StatusCode == http.StatusNotModified && page == "" {
			resp.Body.Close()
			return nil, etag, true, nil
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, "", false, errors.New("connector location request failed")
		}
		tag := resp.Header.Get("ETag")
		if page == "" {
			resultTag = tag
		} else if resultTag != tag {
			resp.Body.Close()
			return nil, "", false, errors.New("connector location snapshot changed during pagination")
		}
		var result struct {
			Locations []ConnectorCredentialLocation `json:"connector_credential_locations"`
			Next      string                        `json:"next_page_token"`
		}
		err = json.NewDecoder(resp.Body).Decode(&result)
		resp.Body.Close()
		if err != nil {
			return nil, "", false, errors.New("invalid connector location response")
		}
		rows = append(rows, result.Locations...)
		if result.Next == "" {
			return rows, resultTag, false, nil
		}
		if seen[result.Next] {
			return nil, "", false, errors.New("invalid connector location pagination")
		}
		seen[result.Next] = true
		page = result.Next
	}
}
