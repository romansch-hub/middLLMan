package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
)

// vendorPublicKeyB64 is the base64-encoded Ed25519 public key of the license
// vendor. The matching private key never ships with the binary — it stays with
// the vendor and is used by cmd/licensor to sign licenses.
//
// This is a development key. For production, regenerate with
// `go run ./cmd/licensor init` and replace this value.
const vendorPublicKeyB64 = "TYQbnhEYWXo/L5jrUYkx+ZdKf1nDaqFO/KAAm4gvQ4A="

// VendorPublicKey returns the embedded vendor Ed25519 public key.
func VendorPublicKey() (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(vendorPublicKeyB64)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("license: embedded vendor public key is not configured (run cmd/licensor init)")
	}
	return ed25519.PublicKey(raw), nil
}
