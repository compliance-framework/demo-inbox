package webhook

import (
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Standard Webhooks spec's published test vector (also used by its reference libraries).
const (
	specSecret    = "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw"
	specID        = "msg_p5jXN8AQM9LWM0D4loKWxJek"
	specTimestamp = "1614265330"
	specBody      = `{"test": 2432232314}`
	specSignature = "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE="
)

func specVerifier(t *testing.T, at time.Time) *Verifier {
	t.Helper()
	key, err := ParseSecret(specSecret)
	if err != nil {
		t.Fatalf("ParseSecret: %v", err)
	}
	return NewVerifier(key, func() time.Time { return at })
}

func specTime() time.Time { return time.Unix(1614265330, 0) }

func TestSignatureMatchesSpecVector(t *testing.T) {
	key, err := ParseSecret(specSecret)
	if err != nil {
		t.Fatal(err)
	}
	if got := Signature(key, specID, specTimestamp, []byte(specBody)); got != specSignature {
		t.Fatalf("Signature = %q, want %q", got, specSignature)
	}
}

func TestVerify(t *testing.T) {
	other := "v1,Ceo5qEr07ixe2NLpvHk3FH9bwy/WavXrAFQ/9tdO6mc="
	tests := []struct {
		name      string
		id        string
		timestamp string
		signature string
		body      string
		at        time.Time
		want      error
	}{
		{name: "spec vector", want: nil},
		{name: "several signatures, one valid", signature: other + " " + specSignature, want: nil},
		{name: "valid signature first", signature: specSignature + " " + other, want: nil},
		{name: "unknown versions are ignored", signature: "v1a," + strings.TrimPrefix(specSignature, "v1,") + " " + specSignature, want: nil},
		{name: "only an unknown version", signature: "v2," + strings.TrimPrefix(specSignature, "v1,"), want: ErrNoMatchingSignature},
		{name: "wrong signature", signature: other, want: ErrNoMatchingSignature},
		{name: "partial signature", signature: specSignature[:len(specSignature)-4], want: ErrNoMatchingSignature},
		{name: "not base64", signature: "v1,!!!not-base64!!!", want: ErrNoMatchingSignature},
		{name: "no comma", signature: "g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", want: ErrNoMatchingSignature},
		{name: "tampered body", body: `{"test": 2432232315}`, want: ErrNoMatchingSignature},
		{name: "other id", id: "msg_p5jXN8AQM9LWM0D4loKWxJel", want: ErrNoMatchingSignature},
		{name: "missing id", id: "-", want: ErrMissingHeaders},
		{name: "missing timestamp", timestamp: "-", want: ErrMissingHeaders},
		{name: "missing signature", signature: "-", want: ErrMissingHeaders},
		{name: "timestamp not a number", timestamp: "yesterday", want: ErrInvalidTimestamp},
		{name: "4m59s old", at: specTime().Add(Tolerance - time.Second), want: nil},
		{name: "5m1s old", at: specTime().Add(Tolerance + time.Second), want: ErrStaleTimestamp},
		{name: "5m1s in the future", at: specTime().Add(-Tolerance - time.Second), want: ErrStaleTimestamp},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, ts, sig, body := specID, specTimestamp, specSignature, specBody
			if tt.id != "" {
				id = tt.id
			}
			if tt.timestamp != "" {
				ts = tt.timestamp
			}
			if tt.signature != "" {
				sig = tt.signature
			}
			if tt.body != "" {
				body = tt.body
			}
			for _, p := range []*string{&id, &ts, &sig} {
				if *p == "-" {
					*p = ""
				}
			}
			at := tt.at
			if at.IsZero() {
				at = specTime()
			}
			err := specVerifier(t, at).Verify(id, ts, sig, []byte(body))
			if !errors.Is(err, tt.want) {
				t.Fatalf("Verify = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyWrongSecret(t *testing.T) {
	key := []byte("fake-test-secret-do-not-use-0001")
	v := NewVerifier(key, specTime)
	if err := v.Verify(specID, specTimestamp, specSignature, []byte(specBody)); !errors.Is(err, ErrNoMatchingSignature) {
		t.Fatalf("Verify with the wrong secret = %v, want ErrNoMatchingSignature", err)
	}
	// And a signature made with that secret verifies with it.
	ts := strconv.FormatInt(specTime().Unix(), 10)
	if err := v.Verify("msg_1", ts, Signature(key, "msg_1", ts, []byte("{}")), []byte("{}")); err != nil {
		t.Fatalf("Verify own signature: %v", err)
	}
}

func TestParseSecret(t *testing.T) {
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", n))) }
	tests := []struct {
		name    string
		secret  string
		wantErr bool
	}{
		{name: "spec secret", secret: specSecret},
		{name: "24 bytes", secret: "whsec_" + b64(24)},
		{name: "64 bytes", secret: "whsec_" + b64(64)},
		{name: "no prefix", secret: strings.TrimPrefix(specSecret, "whsec_"), wantErr: true},
		{name: "not base64", secret: "whsec_not base64!", wantErr: true},
		{name: "23 bytes", secret: "whsec_" + b64(23), wantErr: true},
		{name: "65 bytes", secret: "whsec_" + b64(65), wantErr: true},
		{name: "empty", secret: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseSecret(tt.secret)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseSecret err = %v, wantErr %v", err, tt.wantErr)
			}
			if err != nil && tt.secret != "" && strings.Contains(err.Error(), strings.TrimPrefix(tt.secret, "whsec_")) {
				t.Fatalf("error leaks the secret: %v", err)
			}
		})
	}
}
