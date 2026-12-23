package connectorruntime

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	transcript "github.com/HaikeiLabs/kei-connector-runtime/internal/transcript"
)

const transcriptSigningKeyPath = "transcripts/installation-signing-key.json"
const transcriptSigningKeyMaxAge = 365 * 24 * time.Hour

// transcriptSigningKeyState keeps the private key only in the protected runtime
// state directory. Public status is derived from registered_at/key_id; an
// unregistered key is never eligible to sign a transcript.
type transcriptSigningKeyState struct {
	Algorithm            string    `json:"algorithm"`
	KeyID                string    `json:"key_id,omitempty"`
	Status               string    `json:"status"`
	CredentialHash       string    `json:"credential_hash"`
	CreatedAt            time.Time `json:"created_at"`
	RegisteredAt         time.Time `json:"registered_at,omitempty"`
	PrivateKey           string    `json:"private_key"`
	RegistrationFailures uint64    `json:"registration_failures,omitempty"`
}

type transcriptSigningKeyStatus struct {
	KeyID                string `json:"key_id,omitempty"`
	State                string `json:"state"`
	CaptureAvailable     bool   `json:"capture_available"`
	RegistrationFailures uint64 `json:"registration_failures,omitempty"`
}

func transcriptSigningKeyFile(stateDir string) string {
	return filepath.Join(stateDir, filepath.FromSlash(transcriptSigningKeyPath))
}

func loadTranscriptSigningKey(stateDir string) (*transcriptSigningKeyState, error) {
	path := transcriptSigningKeyFile(stateDir)
	info, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("stat transcript signing key: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return nil, errors.New("transcript signing-key state must be a regular 0600 file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read transcript signing key: %w", err)
	}
	var state transcriptSigningKeyState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("decode transcript signing key: %w", err)
	}
	private, err := base64.StdEncoding.Strict().DecodeString(state.PrivateKey)
	if err != nil || state.Algorithm != "ML-DSA-65" {
		return nil, errors.New("transcript signing-key state is invalid")
	}
	if _, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private); err != nil {
		return nil, errors.New("transcript signing-key private material is invalid")
	}
	return &state, nil
}

func saveTranscriptSigningKey(stateDir string, state transcriptSigningKeyState) error {
	path := transcriptSigningKeyFile(stateDir)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create transcript signing-key state directory: %w", err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		return fmt.Errorf("secure transcript signing-key state directory: %w", err)
	}
	data, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("encode transcript signing-key state: %w", err)
	}
	file, err := os.CreateTemp(dir, ".signing-key-*")
	if err != nil {
		return fmt.Errorf("create transcript signing-key state: %w", err)
	}
	tmp := file.Name()
	defer os.Remove(tmp)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return fmt.Errorf("secure transcript signing-key state: %w", err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write transcript signing-key state: %w", err)
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return fmt.Errorf("sync transcript signing-key state: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close transcript signing-key state: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("activate transcript signing-key state: %w", err)
	}
	return nil
}

func signingCredentialHash(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}

type transcriptSigningKeyRegistrar interface {
	RegisterTranscriptSigningKey(context.Context, string, string) (string, error)
}

// reconcileTranscriptSigningKey runs on bootstrap. Credential changes and
// keys older than the one-year cryptoperiod both produce a fresh key. A
// registration failure is persisted and reported, but does not block unrelated
// runtime services; callers must consult CaptureAvailable before capturing.
func reconcileTranscriptSigningKey(ctx context.Context, stateDir, token string, client transcriptSigningKeyRegistrar, now time.Time, warn io.Writer) transcriptSigningKeyStatus {
	status := transcriptSigningKeyStatus{State: "unavailable"}
	if strings.TrimSpace(stateDir) == "" {
		fmt.Fprintln(warn, "transcript capture unavailable: runtime state directory is not configured")
		return status
	}
	state, err := loadTranscriptSigningKey(stateDir)
	if err != nil {
		fmt.Fprintf(warn, "transcript capture unavailable: signing-key state failed validation: %v\n", err)
		return status
	}
	credentialHash := signingCredentialHash(token)
	if state != nil && state.KeyID != "" && state.RegisteredAt.IsZero() {
		fmt.Fprintln(warn, "transcript capture unavailable: signing-key registration state is incomplete")
		return status
	}
	if state == nil || state.CredentialHash != credentialHash || now.Sub(state.CreatedAt) >= transcriptSigningKeyMaxAge || (state.KeyID == "" && state.RegistrationFailures > 0) {
		failures := uint64(0)
		if state != nil {
			failures = state.RegistrationFailures
		}
		private, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			fmt.Fprintf(warn, "transcript capture unavailable: generate signing key: %v\n", err)
			return status
		}
		state = &transcriptSigningKeyState{
			Algorithm: "ML-DSA-65", Status: "REGISTERING", CredentialHash: credentialHash,
			CreatedAt: now.UTC(), PrivateKey: base64.StdEncoding.EncodeToString(private.Bytes()), RegistrationFailures: failures,
		}
		if err := saveTranscriptSigningKey(stateDir, *state); err != nil {
			fmt.Fprintf(warn, "transcript capture unavailable: persist signing key: %v\n", err)
			return status
		}
	}
	if state.KeyID == "" || state.CredentialHash != credentialHash {
		private, _ := base64.StdEncoding.Strict().DecodeString(state.PrivateKey)
		key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
		if err != nil {
			fmt.Fprintf(warn, "transcript capture unavailable: load signing key: %v\n", err)
			return status
		}
		keyID, err := client.RegisterTranscriptSigningKey(ctx, token, base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()))
		if err != nil || strings.TrimSpace(keyID) == "" {
			state.KeyID = ""
			state.Status = "REGISTRATION_FAILED"
			state.RegisteredAt = time.Time{}
			state.RegistrationFailures++
			if saveErr := saveTranscriptSigningKey(stateDir, *state); saveErr != nil {
				fmt.Fprintf(warn, "transcript capture unavailable: registration failed and failure state could not be saved: %v\n", saveErr)
			} else {
				fmt.Fprintf(warn, "transcript capture unavailable: signing-key registration failed: %v\n", err)
			}
			return transcriptSigningKeyStatus{State: "registration_failed", RegistrationFailures: state.RegistrationFailures}
		}
		state.KeyID = keyID
		state.Status = "ACTIVE"
		state.RegisteredAt = now.UTC()
		if err := saveTranscriptSigningKey(stateDir, *state); err != nil {
			fmt.Fprintf(warn, "transcript capture unavailable: persist signing-key registration: %v\n", err)
			return transcriptSigningKeyStatus{State: "state_error"}
		}
	}
	return transcriptSigningKeyStatus{KeyID: state.KeyID, State: "active", CaptureAvailable: true, RegistrationFailures: state.RegistrationFailures}
}

// TranscriptSigningKeyStatus reports whether a persisted key is registered and
// safe for the capture path to use; malformed or insecure state fails closed.
func TranscriptSigningKeyStatus(stateDir string) transcriptSigningKeyStatus {
	state, err := loadTranscriptSigningKey(stateDir)
	if err != nil || state == nil || state.Status != "ACTIVE" || state.KeyID == "" || state.RegisteredAt.IsZero() || time.Since(state.CreatedAt) >= transcriptSigningKeyMaxAge {
		return transcriptSigningKeyStatus{State: "unavailable"}
	}
	return transcriptSigningKeyStatus{KeyID: state.KeyID, State: "active", CaptureAvailable: true, RegistrationFailures: state.RegistrationFailures}
}

// NewTranscriptSealer binds the chunk sealer to the active, registered
// installation key. Unregistered or invalid key state cannot produce chunks.
func NewTranscriptSealer(stateDir, digestKeyID string, digestKey []byte) (transcript.Sealer, error) {
	privateKey, keyID, err := loadSigningPrivateKey(stateDir)
	if err != nil {
		return transcript.Sealer{}, err
	}
	return transcript.Sealer{
		PipelineVersion: transcript.PipelineVersion,
		DigestKeyID:     digestKeyID,
		DigestKey:       append([]byte(nil), digestKey...),
		SignerKeyID:     keyID,
		Signer:          privateKey,
	}, nil
}

// loadSigningPrivateKey exposes key material only after registration succeeds.
func loadSigningPrivateKey(stateDir string) (*mldsa.PrivateKey, string, error) {
	state, err := loadTranscriptSigningKey(stateDir)
	if err != nil || state == nil || state.Status != "ACTIVE" || state.KeyID == "" || state.RegisteredAt.IsZero() {
		return nil, "", errors.New("registered transcript signing key unavailable")
	}
	private, err := base64.StdEncoding.Strict().DecodeString(state.PrivateKey)
	if err != nil {
		return nil, "", err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), private)
	if err != nil {
		return nil, "", err
	}
	return key, state.KeyID, nil
}
