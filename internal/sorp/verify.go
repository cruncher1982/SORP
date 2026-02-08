package sorp

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"time"
)

func LoadEd25519PublicKeyFromPEM(path string) (ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, errors.New("no PEM block found")
	}
	// PublicKeyInfo ASN.1
	pubAny, err := ParseEd25519PublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return pubAny, nil
}

// Minimal parser: use x/crypto/ssh or crypto/x509 in a fuller version.
// For now, expect raw 32-byte key PEM (not x509). You can adjust later.
func ParseEd25519PublicKey(der []byte) (ed25519.PublicKey, error) {
	// If you store raw key bytes in PEM, der is raw 32 bytes.
	if len(der) == ed25519.PublicKeySize {
		return ed25519.PublicKey(der), nil
	}
	return nil, errors.New("unsupported public key format; use raw 32-byte ed25519 public key PEM for v0")
}

func VerifyEnvelope(pub ed25519.PublicKey, rc *ReplayCache, env *Envelope, expectedRecipient string) error {
	if env.V != "sorp/0" {
		return errors.New("bad version")
	}

	t, err := env.ParsedTime()
	if err != nil {
		return err
	}
	exp := t.Add(time.Duration(env.TTLMS) * time.Millisecond)
	if time.Now().After(exp) {
		return errors.New("expired")
	}

	if expectedRecipient != "" && env.Recipient != expectedRecipient {
		return errors.New("wrong recipient")
	}

	if rc != nil && rc.Seen(env.MsgID, exp) {
		return errors.New("replay detected")
	}

	// Recompute body hash
	bodyCanon, err := CanonicalJSON(env.Body)
	if err != nil {
		return err
	}
	if SHA256Base64URL(bodyCanon) != env.BodyHash {
		return errors.New("body hash mismatch")
	}

	// Prepare signing input (envelope without sig.value)
	signObj := map[string]any{
		"v": env.V, "msg_id": env.MsgID, "ts": env.TS, "ttl_ms": env.TTLMS,
		"sender": env.Sender, "recipient": env.Recipient, "intent": env.Intent,
		"cap": env.Cap, "risk": env.Risk, "body_hash": env.BodyHash,
		"sig": map[string]any{"alg": env.Sig.Alg, "kid": env.Sig.Kid},
	}
	signBytes, err := CanonicalJSON(signObj)
	if err != nil {
		return err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(env.Sig.Value)
	if err != nil {
		return errors.New("bad signature encoding")
	}
	if env.Sig.Alg != "EdDSA" {
		return errors.New("unsupported alg")
	}
	if !ed25519.Verify(pub, signBytes, sigBytes) {
		return errors.New("signature invalid")
	}
	return nil
}
