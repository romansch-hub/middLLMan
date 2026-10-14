// Package license provides Ed25519-signed enterprise license verification.
// A license is a base64url-encoded canonical JSON payload plus a "." and a
// base64url-encoded Ed25519 signature. The binary embeds only the vendor's
// public key; verification is microseconds.
package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Payload is the canonical license content. JSON keys are sorted for
// deterministic signing.
type Payload struct {
	Customer      string    `json:"customer"`
	CustomerEmail string    `json:"customer_email"`
	Edition       string    `json:"edition"` // "enterprise"
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	Features      []string  `json:"features"` // e.g. ["sso", "personal_keys"]
}

// Status is the runtime view of the current license.
type Status struct {
	Loaded     bool      `json:"loaded"`
	Valid      bool      `json:"valid"`
	Edition    string    `json:"edition"`
	Customer   string    `json:"customer"`
	ExpiresAt  time.Time `json:"expires_at"`
	Features   []string  `json:"features"`
	InGrace    bool      `json:"in_grace_period"`
	Error      string    `json:"error,omitempty"`
}

// GracePeriod is how long enterprise features stay active after expiry.
const GracePeriod = 7 * 24 * time.Hour

// Parse verifies a license string against the embedded vendor public key and
// returns the payload. The wire format is:
//
//	base64url(canonical_json) "." base64url(ed25519_signature)
func Parse(licenseStr string, vendorPubKey ed25519.PublicKey) (*Payload, error) {
	parts := strings.SplitN(licenseStr, ".", 2)
	if len(parts) != 2 {
		return nil, errors.New("license: malformed format (expected payload.signature)")
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("license: decode payload: %w", err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("license: decode signature: %w", err)
	}
	if !ed25519.Verify(vendorPubKey, payloadJSON, sig) {
		return nil, errors.New("license: invalid signature")
	}
	var p Payload
	if err := json.Unmarshal(payloadJSON, &p); err != nil {
		return nil, fmt.Errorf("license: parse payload: %w", err)
	}
	return &p, nil
}

// Sign creates a license string from a payload using the vendor's private key.
func Sign(p *Payload, vendorPrivKey ed25519.PrivateKey) (string, error) {
	payloadJSON, err := canonicalJSON(p)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(vendorPrivKey, payloadJSON)
	return base64.RawURLEncoding.EncodeToString(payloadJSON) + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Evaluate checks a parsed payload and returns its runtime status.
func Evaluate(p *Payload, now time.Time) Status {
	features := p.Features
	if features == nil {
		features = []string{}
	}
	st := Status{
		Loaded:    true,
		Edition:   p.Edition,
		Customer:  p.Customer,
		ExpiresAt: p.ExpiresAt,
		Features:  features,
	}
	if now.Before(p.ExpiresAt) {
		st.Valid = true
	} else if now.Before(p.ExpiresAt.Add(GracePeriod)) {
		st.Valid = true
		st.InGrace = true
	}
	return st
}

// HasFeature reports whether the status includes the named feature.
func (s Status) HasFeature(feature string) bool {
	if !s.Valid {
		return false
	}
	for _, f := range s.Features {
		if f == feature {
			return true
		}
	}
	return false
}

// canonicalJSON marshals the payload with sorted keys and no whitespace so
// the signature is deterministic.
func canonicalJSON(p *Payload) ([]byte, error) {
	// Marshal to a map, then re-marshal with sorted keys.
	raw, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return marshalCanonical(m), nil
}

// marshalCanonical produces JSON with sorted keys and no extra whitespace.
func marshalCanonical(v any) []byte {
	switch val := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var sb strings.Builder
		sb.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				sb.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			sb.Write(kb)
			sb.WriteByte(':')
			sb.Write(marshalCanonical(val[k]))
		}
		sb.WriteByte('}')
		return []byte(sb.String())
	case []any:
		var sb strings.Builder
		sb.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				sb.WriteByte(',')
			}
			sb.Write(marshalCanonical(item))
		}
		sb.WriteByte(']')
		return []byte(sb.String())
	default:
		b, _ := json.Marshal(val)
		return b
	}
}
