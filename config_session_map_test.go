package connectorruntime

import (
	"testing"
	"time"
)

func TestSessionMapTTLFromEnv(t *testing.T) {
	cases := []struct {
		name  string
		value string
		want  time.Duration
	}{
		{name: "unset uses 24 hours", value: "", want: 24 * time.Hour},
		{name: "valid duration", value: "48h", want: 48 * time.Hour},
		{name: "longer than the default", value: "168h", want: 168 * time.Hour},
		{name: "malformed uses default", value: "thirty days", want: 24 * time.Hour},
		{name: "zero uses default", value: "0s", want: 24 * time.Hour},
		{name: "negative uses default", value: "-1h", want: 24 * time.Hour},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEI_SESSION_MAP_TTL", tc.value)
			if got := configFromEnv().SessionMapTTL; got != tc.want {
				t.Fatalf("SessionMapTTL with KEI_SESSION_MAP_TTL=%q = %s, want %s", tc.value, got, tc.want)
			}
		})
	}
}
