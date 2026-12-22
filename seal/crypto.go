package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/klauspost/compress/zstd"
)

const (
	signatureContext = "kei-seal/v1 chunk"
	maxPlaintextSize = 4 << 20
)

var hpkeKEM = hpke.MLKEM768P256()

// RecipientPublicKey is a decoded kei-seal/v1 hybrid HPKE recipient key.
type RecipientPublicKey struct {
	KeyID string
	Key   hpke.PublicKey
}

// GenerateRecipientKey creates a hybrid ML-KEM-768/P-256 keypair. The returned
// private key is HPKE's serialized private-key encoding; callers own its storage.
func GenerateRecipientKey() (publicKey, privateKey []byte, err error) {
	priv, err := hpkeKEM.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	privateKey, err = priv.Bytes()
	if err != nil {
		return nil, nil, err
	}
	return append([]byte(nil), priv.PublicKey().Bytes()...), privateKey, nil
}

// EncodeRecipientPublicKey returns the canonical lowercase Bech32m encoding
// of Go HPKE's serialized MLKEM768P256 public key.
func EncodeRecipientPublicKey(key []byte) (string, error) {
	if len(key) != hybridPublicKeySize {
		return "", errors.New("invalid hybrid recipient key size")
	}
	if _, err := hpkeKEM.NewPublicKey(key); err != nil {
		return "", fmt.Errorf("invalid hybrid recipient key: %w", err)
	}
	return encodeBech32m(keyHRP, key)
}

// ParseRecipientPublicKey validates and parses a lowercase keiseal1 Bech32m
// hybrid public key. Bech32's 90-character limit does not apply to this key.
func ParseRecipientPublicKey(keyID, encoded string) (RecipientPublicKey, error) {
	var out RecipientPublicKey
	if !identifierRE.MatchString(keyID) {
		return out, errors.New("invalid kei-seal recipient key ID")
	}
	if len(encoded) != hybridKeyEncodedSize {
		return out, errors.New("invalid hybrid recipient key size")
	}
	raw, err := decodeBech32m(encoded, keyHRP)
	if err != nil {
		return out, err
	}
	if len(raw) != hybridPublicKeySize {
		return out, errors.New("invalid hybrid recipient key size")
	}
	key, err := hpkeKEM.NewPublicKey(raw)
	if err != nil {
		return out, fmt.Errorf("invalid hybrid recipient key: %w", err)
	}
	return RecipientPublicKey{KeyID: keyID, Key: key}, nil
}

// Seal compresses plaintext, encrypts it with a fresh AES-256-GCM key and
// nonce, wraps the key to every recipient, and signs the body and binding.
func Seal(plaintext []byte, binding Binding, recipients []RecipientPublicKey, signerKeyID string, signer *mldsa.PrivateKey) (Envelope, error) {
	var out Envelope
	if len(plaintext) > maxPlaintextSize {
		return out, errors.New("transcript chunk exceeds 4 MiB")
	}
	if signer == nil || !identifierRE.MatchString(signerKeyID) || len(recipients) == 0 {
		return out, errors.New("signer and at least one valid recipient are required")
	}
	bindingBytes, err := binding.Canonical()
	if err != nil {
		return out, err
	}
	compressed, err := compress(plaintext)
	if err != nil {
		return out, err
	}
	dek := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return out, err
	}
	nonce := make([]byte, NonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return out, err
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		return out, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return out, err
	}
	body := gcm.Seal(nil, nonce, compressed, bindingBytes)
	wraps := make([]Wrap, 0, len(recipients))
	seen := make(map[string]struct{}, len(recipients))
	for _, recipient := range recipients {
		if recipient.Key == nil || !identifierRE.MatchString(recipient.KeyID) || recipient.Key.KEM().ID() != hpkeKEM.ID() {
			return out, errors.New("invalid hybrid recipient")
		}
		if _, exists := seen[recipient.KeyID]; exists {
			return out, errors.New("duplicate recipient key ID")
		}
		seen[recipient.KeyID] = struct{}{}
		wrap, err := wrapDEK(recipient, bindingBytes, dek)
		if err != nil {
			return out, err
		}
		wraps = append(wraps, wrap)
	}
	out = Envelope{Header: Header{
		V: Version, Suite: Suite, Binding: binding,
		Nonce: base64.StdEncoding.EncodeToString(nonce), Wraps: wraps,
		Sig: Signature{KeyID: signerKeyID, Alg: "ML-DSA-65"},
	}, Body: body}
	message, err := signatureMessage(bindingBytes, nonce, body)
	if err != nil {
		return Envelope{}, err
	}
	signature, err := signer.SignDeterministic(message, &mldsa.Options{Context: signatureContext})
	if err != nil {
		return Envelope{}, err
	}
	out.Header.Sig.Value = base64.StdEncoding.EncodeToString(signature)
	if err := out.Header.Validate(); err != nil {
		return Envelope{}, err
	}
	return out, nil
}

// Verify checks the ML-DSA-65 signature against the exact v1 signed message.
func Verify(envelope Envelope, signer *mldsa.PublicKey) error {
	if signer == nil {
		return errors.New("signing public key is required")
	}
	if err := envelope.Header.Validate(); err != nil {
		return err
	}
	if len(envelope.Body) < TagBytes {
		return fmt.Errorf("%w: ciphertext is shorter than GCM tag", ErrInvalidEnvelope)
	}
	binding, err := envelope.Header.Binding.Canonical()
	if err != nil {
		return err
	}
	nonce, _ := base64.StdEncoding.Strict().DecodeString(envelope.Header.Nonce)
	sig, _ := base64.StdEncoding.Strict().DecodeString(envelope.Header.Sig.Value)
	message, err := signatureMessage(binding, nonce, envelope.Body)
	if err != nil {
		return err
	}
	return mldsa.Verify(signer, message, sig, &mldsa.Options{Context: signatureContext})
}

// Open verifies the signature, opens one recipient wrap, authenticates the
// binding as AES-GCM AAD, and strictly decompresses the zstd frame.
func Open(envelope Envelope, recipientKeyID string, privateKey []byte, signer *mldsa.PublicKey) ([]byte, error) {
	if err := Verify(envelope, signer); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}
	var wrap *Wrap
	for i := range envelope.Header.Wraps {
		if envelope.Header.Wraps[i].KeyID == recipientKeyID {
			wrap = &envelope.Header.Wraps[i]
			break
		}
	}
	if wrap == nil {
		return nil, errors.New("recipient wrap not found")
	}
	priv, err := hpkeKEM.NewPrivateKey(privateKey)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient private key: %w", err)
	}
	enc, _ := base64.StdEncoding.Strict().DecodeString(wrap.Enc)
	ct, _ := base64.StdEncoding.Strict().DecodeString(wrap.CT)
	binding, err := envelope.Header.Binding.Canonical()
	if err != nil {
		return nil, err
	}
	dek, err := unwrapDEK(priv, recipientKeyID, binding, enc, ct)
	if err != nil {
		return nil, fmt.Errorf("open recipient wrap: %w", err)
	}
	if len(dek) != 32 {
		return nil, errors.New("wrapped DEK has invalid length")
	}
	nonce, _ := base64.StdEncoding.Strict().DecodeString(envelope.Header.Nonce)
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	compressed, err := gcm.Open(nil, nonce, envelope.Body, binding)
	if err != nil {
		return nil, fmt.Errorf("authenticate transcript body: %w", err)
	}
	return decompress(compressed)
}

// Rewrap adds a recipient wrap without modifying the body or signature.
func Rewrap(envelope Envelope, oldRecipientID string, oldPrivateKey []byte, newRecipient RecipientPublicKey, signer *mldsa.PublicKey) (Envelope, error) {
	if err := Verify(envelope, signer); err != nil {
		return Envelope{}, fmt.Errorf("signature verification failed: %w", err)
	}
	if newRecipient.Key == nil || !identifierRE.MatchString(newRecipient.KeyID) || newRecipient.Key.KEM().ID() != hpkeKEM.ID() {
		return Envelope{}, errors.New("invalid new recipient")
	}
	for _, existing := range envelope.Header.Wraps {
		if existing.KeyID == newRecipient.KeyID {
			return Envelope{}, errors.New("recipient key ID already exists")
		}
	}
	old, err := hpkeKEM.NewPrivateKey(oldPrivateKey)
	if err != nil {
		return Envelope{}, err
	}
	var oldWrap *Wrap
	for i := range envelope.Header.Wraps {
		if envelope.Header.Wraps[i].KeyID == oldRecipientID {
			oldWrap = &envelope.Header.Wraps[i]
			break
		}
	}
	if oldWrap == nil {
		return Envelope{}, errors.New("source recipient wrap not found")
	}
	binding, err := envelope.Header.Binding.Canonical()
	if err != nil {
		return Envelope{}, err
	}
	enc, _ := base64.StdEncoding.Strict().DecodeString(oldWrap.Enc)
	ct, _ := base64.StdEncoding.Strict().DecodeString(oldWrap.CT)
	dek, err := unwrapDEK(old, oldRecipientID, binding, enc, ct)
	if err != nil {
		return Envelope{}, err
	}
	newWrap, err := wrapDEK(newRecipient, binding, dek)
	if err != nil {
		return Envelope{}, err
	}
	out := Envelope{Header: envelope.Header, Body: append([]byte(nil), envelope.Body...)}
	out.Header.Wraps = append(append([]Wrap(nil), envelope.Header.Wraps...), newWrap)
	return out, out.Header.Validate()
}

func wrapDEK(recipient RecipientPublicKey, binding, dek []byte) (Wrap, error) {
	info := wrapInfo(recipient.KeyID, binding)
	enc, sender, err := hpke.NewSender(recipient.Key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return Wrap{}, err
	}
	ct, err := sender.Seal(nil, dek)
	if err != nil {
		return Wrap{}, err
	}
	return Wrap{KeyID: recipient.KeyID, Enc: base64.StdEncoding.EncodeToString(enc), CT: base64.StdEncoding.EncodeToString(ct)}, nil
}

func unwrapDEK(private hpke.PrivateKey, keyID string, binding, enc, ct []byte) ([]byte, error) {
	receiver, err := hpke.NewRecipient(enc, private, hpke.HKDFSHA256(), hpke.AES256GCM(), wrapInfo(keyID, binding))
	if err != nil {
		return nil, err
	}
	return receiver.Open(nil, ct)
}

func wrapInfo(keyID string, binding []byte) []byte {
	digest := sha256.Sum256(binding)
	return []byte("kei-seal/v1|" + keyID + "|" + hex.EncodeToString(digest[:]))
}

func signatureMessage(binding, nonce, body []byte) ([]byte, error) {
	bodyDigest := sha256.Sum256(body)
	material := make([]byte, 0, len(binding)+len(nonce)+len(bodyDigest))
	material = append(material, binding...)
	material = append(material, nonce...)
	material = append(material, bodyDigest[:]...)
	digest := sha256.Sum256(material)
	return digest[:], nil
}

func compress(plaintext []byte) ([]byte, error) {
	encoder, err := zstd.NewWriter(nil,
		zstd.WithEncoderLevel(zstd.EncoderLevelFromZstd(3)),
		zstd.WithEncoderCRC(true),
		zstd.WithSingleSegment(true),
	)
	if err != nil {
		return nil, err
	}
	defer encoder.Close()
	return encoder.EncodeAll(plaintext, nil), nil
}

func decompress(compressed []byte) ([]byte, error) {
	decoder, err := zstd.NewReader(bytes.NewReader(compressed), zstd.WithDecoderMaxMemory(16<<20), zstd.WithDecoderMaxWindow(8<<20))
	if err != nil {
		return nil, err
	}
	defer decoder.Close()
	result, err := io.ReadAll(io.LimitReader(decoder, maxPlaintextSize+1))
	if err != nil {
		return nil, err
	}
	if len(result) > maxPlaintextSize {
		return nil, errors.New("decompressed transcript chunk exceeds 4 MiB")
	}
	return result, nil
}
