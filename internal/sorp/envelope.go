package sorp

import (
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"time"
)

type Signature struct {
	Alg   string `json:"alg"`
	Kid   string `json:"kid,omitempty"`
	Value string `json:"value"` // base64url
}

type Envelope struct {
	V         string      `json:"v"`
	MsgID     string      `json:"msg_id"`
	TS        string      `json:"ts"`     // RFC3339
	TTLMS     int64       `json:"ttl_ms"` // milliseconds
	Sender    string      `json:"sender"`
	Recipient string      `json:"recipient"`
	Intent    string      `json:"intent"`
	Cap       string      `json:"cap"`
	Risk      string      `json:"risk,omitempty"`
	Body      interface{} `json:"body,omitempty"`
	BodyHash  string      `json:"body_hash"`
	Sig       Signature   `json:"sig"`
}

func (e *Envelope) ParsedTime() (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, e.TS)
	if err != nil {
		return time.Time{}, err
	}
	return t, nil
}

func Base64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func SHA256Base64URL(b []byte) string {
	h := sha256.Sum256(b)
	return Base64URL(h[:])
}

var ErrInvalid = errors.New("invalid envelope")
