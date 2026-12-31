package loginkeychain

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"
)

// ExpiryOf returns the expiry carried in the token's own exp claim, without
// verifying the signature. A live decision uses it to end a login session the
// moment its token's exp has passed; the signature was already verified when
// the session was opened. It returns ok=false when the token is malformed or
// carries no numeric exp.
func ExpiryOf(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	return time.Unix(*claims.Exp, 0), true
}
