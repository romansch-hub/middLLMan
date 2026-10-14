package license

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"
)

// devPrivateKeyB64 is the development private key matching the embedded
// public key in pubkey.go. It is only used in tests.
const devPrivateKeyB64 = "fgnnY2DIMuWhbt01Q8ldA/i30/VakYHRcIAXGhJfa4NNhBueERhZej8vmOtRiTH5l0p/WcNqoU78oACbiC9DgA=="

func TestEmbeddedKeyPair(t *testing.T) {
	pub, err := VendorPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	privRaw, err := base64.StdEncoding.DecodeString(devPrivateKeyB64)
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.PrivateKey(privRaw)

	// Sign with the dev private key, verify with the embedded public key.
	p := &Payload{
		Customer:      "E2E Test Inc",
		CustomerEmail: "e2e@test.com",
		Edition:       "enterprise",
		IssuedAt:      time.Now().UTC(),
		ExpiresAt:     time.Now().Add(365 * 24 * time.Hour).UTC(),
		Features:      []string{"sso", "personal_keys"},
	}
	lic, err := Sign(p, priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := Parse(lic, pub)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Customer != "E2E Test Inc" {
		t.Errorf("Customer = %q", parsed.Customer)
	}
	st := Evaluate(parsed, time.Now())
	if !st.Valid {
		t.Error("license should be valid")
	}
	if !st.HasFeature("personal_keys") {
		t.Error("should have personal_keys feature")
	}
	if !st.HasFeature("sso") {
		t.Error("should have sso feature")
	}
}

func TestEmbeddedKeyRejectsForeignSignature(t *testing.T) {
	pub, err := VendorPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	// Generate a different key pair and try to forge a license.
	_, foreignPriv, _ := ed25519.GenerateKey(nil)
	p := &Payload{
		Customer:  "Forged",
		Edition:   "enterprise",
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour),
		Features:  []string{"sso", "personal_keys"},
	}
	lic, err := Sign(p, foreignPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Parse(lic, pub)
	if err == nil {
		t.Error("should reject license signed with wrong key")
	}
}
