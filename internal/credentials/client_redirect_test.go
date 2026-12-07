package credentials

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// An OpenShell placeholder goes to the control plane only, so the delivery
// client must not carry it to a redirect target on the same host.
func TestDeliveryClientDoesNotFollowRedirectsWithAPlaceholder(t *testing.T) {
	const placeholder = "openshell:resolve:env:v7_KEI_RUNTIME_TOKEN"
	followed := false
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed = true }))
	defer target.Close()
	var auth []string
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer controlPlane.Close()

	client := newDeliveryClient(controlPlane.URL, time.Second)
	if _, err := client.ClaimDelivery(context.Background(), placeholder, claimRequest{}); err == nil {
		t.Error("claim accepted a redirect")
	}
	if err := client.AcknowledgeDelivery(context.Background(), placeholder, ackRequest{}); err == nil {
		t.Error("acknowledge accepted a redirect")
	}
	if followed {
		t.Error("the placeholder was sent to the redirect target")
	}
	if len(auth) != 2 || auth[0] != "Bearer "+placeholder || auth[1] != "Bearer "+placeholder {
		t.Errorf("control plane saw Authorization %q", auth)
	}
}
