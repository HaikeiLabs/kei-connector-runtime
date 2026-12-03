// Package listenaddr classifies the TCP listen address of kei-proxy serve.
// The governed surface of serve is its owner-only Unix socket; the TCP
// listener binds to loopback unless an operator sets a wider address.
package listenaddr

import (
	"net"
	"strings"
)

// IsLoopback reports whether addr (host:port) binds only to a loopback
// interface. An empty host, an unspecified address (0.0.0.0, ::) and any
// hostname other than localhost count as wider than loopback.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
