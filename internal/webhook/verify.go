// Package webhook verifies Standard Webhooks v1 (symmetric HMAC-SHA256) signatures.
// See https://www.standardwebhooks.com/ and the spec's "Verifying webhook authenticity".
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

// Tolerance is how far webhook-timestamp may be from the receiver's clock, in either direction.
const Tolerance = 5 * time.Minute

const (
	secretPrefix   = "whsec_"
	minSecretBytes = 24
	maxSecretBytes = 64
)

// Verification errors.
var (
	ErrMissingHeaders      = errors.New("missing webhook-id, webhook-timestamp or webhook-signature header")
	ErrInvalidTimestamp    = errors.New("webhook-timestamp is not a unix timestamp")
	ErrStaleTimestamp      = errors.New("webhook-timestamp is outside the tolerance")
	ErrNoMatchingSignature = errors.New("no matching signature")
)

// ParseSecret decodes a Standard Webhooks secret: "whsec_" followed by the base64 of 24 to 64
// bytes. Errors never include the secret.
func ParseSecret(s string) ([]byte, error) {
	encoded, ok := strings.CutPrefix(s, secretPrefix)
	if !ok {
		return nil, errors.New("secret must start with " + secretPrefix)
	}
	key, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, errors.New("secret is not valid base64 after " + secretPrefix)
	}
	if len(key) < minSecretBytes || len(key) > maxSecretBytes {
		return nil, errors.New("secret must decode to 24 to 64 bytes")
	}
	return key, nil
}

// Signature returns the webhook-signature value ("v1,<base64>") for a message.
func Signature(key []byte, id, timestamp string, body []byte) string {
	return "v1," + base64.StdEncoding.EncodeToString(mac(key, id, timestamp, body))
}

func mac(key []byte, id, timestamp string, body []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(id + "." + timestamp + "."))
	h.Write(body)
	return h.Sum(nil)
}

// Verifier checks Standard Webhooks v1 signatures with one secret.
type Verifier struct {
	key []byte
	now func() time.Time
}

// NewVerifier returns a Verifier for a decoded secret (see ParseSecret). now defaults to
// time.Now when nil.
func NewVerifier(key []byte, now func() time.Time) *Verifier {
	if now == nil {
		now = time.Now
	}
	return &Verifier{key: key, now: now}
}

// Verify checks the three Standard Webhooks headers against body. The signature header may
// carry several space-separated signatures; one matching v1 signature is enough. Signatures
// of other versions are ignored.
func (v *Verifier) Verify(id, timestamp, signatures string, body []byte) error {
	if id == "" || timestamp == "" || signatures == "" {
		return ErrMissingHeaders
	}
	secs, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return ErrInvalidTimestamp
	}
	now := v.now().Unix()
	tolerance := int64(Tolerance / time.Second)
	if secs < now-tolerance || secs > now+tolerance {
		return ErrStaleTimestamp
	}
	expected := mac(v.key, id, timestamp, body)
	for _, sig := range strings.Fields(signatures) {
		version, encoded, ok := strings.Cut(sig, ",")
		if !ok || version != "v1" {
			continue
		}
		got, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			continue
		}
		if hmac.Equal(got, expected) {
			return nil
		}
	}
	return ErrNoMatchingSignature
}
