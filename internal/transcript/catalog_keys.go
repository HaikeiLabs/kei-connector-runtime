package transcript

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/HaikeiLabs/kei-connector-runtime/seal"
)

// CatalogTranscriptKeyMaterial is the strict, transcript-purpose material
// returned by the existing runtime audit-encryption-recipients contract.
type CatalogTranscriptKeyMaterial struct {
	Recipients  []seal.RecipientPublicKey
	DigestKeyID string
	DigestKey   []byte
	ExpiresAt   time.Time
}

// FetchTranscriptKeyMaterial calls only the existing recipients endpoint with
// purpose=transcript. Missing/malformed digest material and empty recipients
// are errors; there is no audit_args or plain-digest fallback.
func FetchTranscriptKeyMaterial(ctx context.Context, baseURL, token string, client *http.Client) (CatalogTranscriptKeyMaterial, error) {
	var out CatalogTranscriptKeyMaterial
	base, err := url.Parse(strings.TrimRight(baseURL, "/") + "/api/v1/runtime/audit-encryption-recipients")
	if err != nil || base.Host == "" || (base.Scheme != "https" && base.Scheme != "http") || strings.TrimSpace(token) == "" {
		return out, errors.New("transcript recipient endpoint and runtime token are required")
	}
	query := base.Query()
	query.Set("purpose", "transcript")
	base.RawQuery = query.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.String(), nil)
	if err != nil {
		return out, fmt.Errorf("build transcript recipient request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return out, fmt.Errorf("fetch transcript recipient material: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("transcript recipient endpoint returned HTTP %d", resp.StatusCode)
	}
	var body struct {
		Recipients []struct {
			KeyID     string `json:"key_id"`
			PublicKey string `json:"public_key"`
			Kind      string `json:"kind"`
		} `json:"recipients"`
		DigestKeyID string `json:"digest_key_id"`
		DigestKey   string `json:"digest_key"`
		ExpiresAt   string `json:"expires_at"`
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, 1<<20))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return out, fmt.Errorf("decode transcript recipient material: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return CatalogTranscriptKeyMaterial{}, errors.New("transcript recipient response has trailing data")
	}
	if len(body.Recipients) == 0 || body.DigestKeyID == "" || body.DigestKey == "" || body.ExpiresAt == "" {
		return out, errors.New("transcript recipient response is incomplete")
	}
	out.Recipients = make([]seal.RecipientPublicKey, len(body.Recipients))
	seen := make(map[string]struct{}, len(body.Recipients))
	for i, recipient := range body.Recipients {
		if recipient.Kind != "customer" && recipient.Kind != "escrow" {
			return CatalogTranscriptKeyMaterial{}, errors.New("transcript recipient has unsupported kind")
		}
		parsed, err := seal.ParseRecipientPublicKey(recipient.KeyID, recipient.PublicKey)
		if err != nil {
			return CatalogTranscriptKeyMaterial{}, fmt.Errorf("invalid transcript recipient public key: %w", err)
		}
		if _, ok := seen[parsed.KeyID]; ok {
			return CatalogTranscriptKeyMaterial{}, errors.New("duplicate transcript recipient key ID")
		}
		seen[parsed.KeyID] = struct{}{}
		out.Recipients[i] = parsed
	}
	key, err := base64.StdEncoding.Strict().DecodeString(body.DigestKey)
	if err != nil || len(key) != 32 {
		return CatalogTranscriptKeyMaterial{}, errors.New("transcript digest key must be base64 of 32 bytes")
	}
	if body.DigestKeyID == "" {
		return CatalogTranscriptKeyMaterial{}, errors.New("transcript digest key ID is required")
	}
	expires, err := time.Parse(time.RFC3339, body.ExpiresAt)
	if err != nil || !expires.After(time.Now()) {
		return CatalogTranscriptKeyMaterial{}, errors.New("transcript recipient material is expired or has invalid expiry")
	}
	out.DigestKeyID, out.DigestKey, out.ExpiresAt = body.DigestKeyID, key, expires
	return out, nil
}
