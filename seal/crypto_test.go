package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"io"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func testSigner(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, 32)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testRecipient(t *testing.T, id string) (RecipientPublicKey, []byte) {
	t.Helper()
	pub, priv, err := GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := hpke.MLKEM768P256().NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return RecipientPublicKey{KeyID: id, Key: parsed}, priv
}

func TestSealOpenAndHPKEInterop(t *testing.T) {
	plaintext := []byte("{\"record_seq\":1}\n{\"record_seq\":2}\n")
	signer := testSigner(t)
	pubA, privA := testRecipient(t, "recipient_a")
	pubB, privB := testRecipient(t, "recipient_b")
	pubC, privC := testRecipient(t, "recipient_c")
	env, err := Seal(plaintext, vectorHeader().Binding, []RecipientPublicKey{pubA, pubB, pubC}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(env, signer.PublicKey()); err != nil {
		t.Fatal(err)
	}
	if len(env.Body) < 16 {
		t.Fatalf("body lacks GCM tag: %d bytes", len(env.Body))
	}
	for _, tc := range []struct {
		id   string
		priv []byte
	}{{"recipient_a", privA}, {"recipient_b", privB}, {"recipient_c", privC}} {
		got, err := Open(env, tc.id, tc.priv, signer.PublicKey())
		if err != nil || !bytes.Equal(got, plaintext) {
			t.Fatalf("open %s: got %q, err %v", tc.id, got, err)
		}
	}

	// Independently use the stdlib HPKE API and the wire-format info string.
	binding, _ := env.Header.Binding.Canonical()
	wrap := env.Header.Wraps[0]
	enc, _ := base64.StdEncoding.DecodeString(wrap.Enc)
	ct, _ := base64.StdEncoding.DecodeString(wrap.CT)
	priv, _ := hpke.MLKEM768P256().NewPrivateKey(privA)
	bindingDigest := sha256.Sum256(binding)
	info := []byte("kei-seal/v1|" + wrap.KeyID + "|" + hex.EncodeToString(bindingDigest[:]))
	receiver, err := hpke.NewRecipient(enc, priv, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	dek, err := receiver.Open(nil, ct)
	if err != nil || len(dek) != 32 {
		t.Fatalf("stdlib HPKE interoperability: DEK length %d, err %v", len(dek), err)
	}
	block, _ := aes.NewCipher(dek)
	gcm, _ := cipher.NewGCM(block)
	nonce, _ := base64.StdEncoding.DecodeString(env.Header.Nonce)
	compressed, err := gcm.Open(nil, nonce, env.Body, binding)
	if err != nil {
		t.Fatal(err)
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	independent, err := io.ReadAll(decoder)
	if err != nil || !bytes.Equal(independent, plaintext) {
		t.Fatalf("independent zstd decode: %q, %v", independent, err)
	}
}

func TestRewrapPreservesBodyAndSignature(t *testing.T) {
	signer := testSigner(t)
	oldPub, oldPriv := testRecipient(t, "old_recipient")
	newPub, newPriv := testRecipient(t, "new_recipient")
	env, err := Seal([]byte("line\n"), vectorHeader().Binding, []RecipientPublicKey{oldPub}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	beforeSig := env.Header.Sig
	beforeBody := append([]byte(nil), env.Body...)
	rewrapped, err := Rewrap(env, oldPub.KeyID, oldPriv, newPub, signer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rewrapped.Body, beforeBody) || rewrapped.Header.Sig != beforeSig {
		t.Fatal("rewrap modified body or signature")
	}
	if err := Verify(rewrapped, signer.PublicKey()); err != nil {
		t.Fatalf("signature after rewrap: %v", err)
	}
	got, err := Open(rewrapped, newPub.KeyID, newPriv, signer.PublicKey())
	if err != nil || string(got) != "line\n" {
		t.Fatalf("open rewrapped envelope: %q, %v", got, err)
	}
}

func TestStrictVerificationRejectsTampering(t *testing.T) {
	signer := testSigner(t)
	recipient, priv := testRecipient(t, "recipient_a")
	env, err := Seal([]byte("secret\n"), vectorHeader().Binding, []RecipientPublicKey{recipient}, "signer_01", signer)
	if err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*Envelope){
		"body": func(e *Envelope) { e.Body[0] ^= 1 },
		"nonce": func(e *Envelope) {
			e.Header.Nonce = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x23}, NonceBytes))
		},
		"binding": func(e *Envelope) { e.Header.Binding.ChunkSeq++ },
		"signature": func(e *Envelope) {
			sig, _ := base64.StdEncoding.DecodeString(e.Header.Sig.Value)
			sig[0] ^= 1
			e.Header.Sig.Value = base64.StdEncoding.EncodeToString(sig)
		},
		"wrap": func(e *Envelope) {
			ct, _ := base64.StdEncoding.DecodeString(e.Header.Wraps[0].CT)
			ct[0] ^= 1
			e.Header.Wraps[0].CT = base64.StdEncoding.EncodeToString(ct)
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			changed := Envelope{Header: env.Header, Body: append([]byte(nil), env.Body...)}
			changed.Header.Wraps = append([]Wrap(nil), env.Header.Wraps...)
			mutate(&changed)
			_, err := Open(changed, recipient.KeyID, priv, signer.PublicKey())
			if err == nil {
				t.Fatal("tampered envelope opened")
			}
		})
	}
}

func TestSignatureMessageKnownAnswer(t *testing.T) {
	binding, err := vectorHeader().Binding.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{0x11}, NonceBytes)
	body := []byte("known-answer-body")
	message, err := signatureMessage(binding, nonce, body)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(message), "13a007fa9edcaba30755bc57f7dd7dad28428f952e0946299ee8a7c7b276338f"; got != want {
		t.Fatalf("signature-message KAT = %s", got)
	}
	signer := testSigner(t)
	sig, err := signer.SignDeterministic(message, &mldsa.Options{Context: signatureContext})
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != 3309 || mldsa.Verify(signer.PublicKey(), message, sig, &mldsa.Options{Context: signatureContext}) != nil {
		t.Fatal("ML-DSA-65 known-answer signature did not verify")
	}
	sigDigest := sha256.Sum256(sig)
	if got, want := hex.EncodeToString(sigDigest[:]), "2f97a97115e01077875030c2954aa75af0a4636d29b9e90454aeee9054363c7d"; got != want {
		t.Fatalf("ML-DSA-65 signature KAT = %s", got)
	}
	recipient, _ := testRecipient(t, "key_vector")
	encoded, err := EncodeRecipientPublicKey(recipient.Key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseRecipientPublicKey(recipient.KeyID, encoded)
	if err != nil || !bytes.Equal(parsed.Key.Bytes(), recipient.Key.Bytes()) {
		t.Fatalf("recipient public-key encoding round trip: %v", err)
	}
	if !strings.HasPrefix(encoded, "keiseal1") || len(encoded) <= 90 || strings.ToLower(encoded) != encoded {
		t.Fatal("recipient encoding is not canonical lowercase long-form Bech32m")
	}
}

func TestBech32mStandardKnownAnswer(t *testing.T) {
	decoded, err := decodeBech32m("a1lqfn3a", "a")
	if err != nil || len(decoded) != 0 {
		t.Fatalf("BIP-350 Bech32m vector decode: %x, %v", decoded, err)
	}
	encoded, err := encodeBech32m("a", nil)
	if err != nil || encoded != "a1lqfn3a" {
		t.Fatalf("BIP-350 Bech32m vector encode: %q, %v", encoded, err)
	}
}

func TestRecipientKeyBech32mRejectsMalformedKeys(t *testing.T) {
	pub, _, err := GenerateRecipientKey()
	if err != nil {
		t.Fatal(err)
	}
	valid, err := EncodeRecipientPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	flipChecksum := valid[:len(valid)-1] + string(bech32Charset[(int(bech32Reverse[valid[len(valid)-1]])+1)%len(bech32Charset)])
	badCharset := valid[:len(valid)-1] + "b"
	shortKey, err := encodeBech32m(keyHRP, []byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	badPadding := encodeBech32mWords(keyHRP, []byte{0})
	wrongHRP, err := encodeBech32m("other", pub)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range map[string]string{
		"uppercase":         strings.ToUpper(valid),
		"mixed case":        valid[:1] + strings.ToUpper(valid[1:2]) + valid[2:],
		"checksum":          flipChecksum,
		"charset":           badCharset,
		"wrong HRP":         wrongHRP,
		"wrong key size":    shortKey,
		"non-canonical pad": badPadding,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRecipientPublicKey("key_vector", value); err == nil {
				t.Fatal("malformed recipient key accepted")
			}
		})
	}
	if _, err := EncodeRecipientPublicKey([]byte{1, 2, 3}); err == nil {
		t.Fatal("encoder accepted wrong serialized key size")
	}
}

func TestZstdLevel3FrameHasChecksumAndContentSize(t *testing.T) {
	plain := []byte("compression vector\n")
	compressed, err := compress(plain)
	if err != nil {
		t.Fatal(err)
	}
	if len(compressed) < 6 || compressed[4]&0x04 == 0 || compressed[4]&0xe0 == 0 {
		t.Fatal("zstd frame checksum or content-size flag is absent")
	}
	frameDigest := sha256.Sum256(compressed)
	if got, want := hex.EncodeToString(frameDigest[:]), "7cf9c9ae73ea5913ffe430ed5c603a2f472c10ee43219cf10973c5f018b33776"; got != want {
		t.Fatalf("zstd frame known-answer digest = %s", got)
	}
	decoder, err := zstd.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	defer decoder.Close()
	got, err := io.ReadAll(decoder)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatalf("zstd round trip: %q, %v", got, err)
	}
}
