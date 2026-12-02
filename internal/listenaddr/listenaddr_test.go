package listenaddr

import "testing"

func TestIsLoopback(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:8085": true,
		"127.0.0.2:8085": true,
		"[::1]:8085":     true,
		"localhost:8085": true,
		"LOCALHOST:8085": true,
		":8085":          false,
		"0.0.0.0:8085":   false,
		"[::]:8085":      false,
		"10.0.0.5:8085":  false,
		"example.com:80": false,
		"127.0.0.1":      false, // no port: not a valid listen address
		"":               false,
	} {
		if got := IsLoopback(addr); got != want {
			t.Errorf("IsLoopback(%q) = %v, want %v", addr, got, want)
		}
	}
}
