package license

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"
)

func generateTestKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestSignAndParse(t *testing.T) {
	pub, priv := generateTestKey(t)
	p := &Payload{
		Customer:      "Acme Corp",
		CustomerEmail: "billing@acme.com",
		Edition:       "enterprise",
		IssuedAt:      time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		ExpiresAt:     time.Date(2027, 12, 31, 23, 59, 59, 0, time.UTC),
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
	if parsed.Customer != "Acme Corp" {
		t.Errorf("Customer = %q, want %q", parsed.Customer, "Acme Corp")
	}
	if parsed.Edition != "enterprise" {
		t.Errorf("Edition = %q, want %q", parsed.Edition, "enterprise")
	}
	if len(parsed.Features) != 2 {
		t.Errorf("Features len = %d, want 2", len(parsed.Features))
	}
}

func TestParseBadSignature(t *testing.T) {
	pub, _ := generateTestKey(t)
	_, otherPriv := generateTestKey(t)
	p := &Payload{Customer: "Evil", Edition: "enterprise", ExpiresAt: time.Now().Add(24 * time.Hour)}
	lic, _ := Sign(p, otherPriv)
	_, err := Parse(lic, pub)
	if err == nil {
		t.Error("expected error for wrong public key")
	}
}

func TestParseMalformed(t *testing.T) {
	pub, _ := generateTestKey(t)
	for _, s := range []string{"", "no-dot", "a.b.c", "!!!.???"} {
		if _, err := Parse(s, pub); err == nil {
			t.Errorf("expected error for %q", s)
		}
	}
}

func TestEvaluateValid(t *testing.T) {
	p := &Payload{
		Edition:   "enterprise",
		ExpiresAt: time.Now().Add(30 * 24 * time.Hour),
		Features:  []string{"sso"},
	}
	st := Evaluate(p, time.Now())
	if !st.Valid {
		t.Error("expected valid license")
	}
	if st.InGrace {
		t.Error("expected no grace period")
	}
	if !st.HasFeature("sso") {
		t.Error("expected sso feature")
	}
	if st.HasFeature("personal_keys") {
		t.Error("unexpected personal_keys feature")
	}
}

func TestEvaluateExpiredInGrace(t *testing.T) {
	p := &Payload{
		Edition:   "enterprise",
		ExpiresAt: time.Now().Add(-2 * 24 * time.Hour), // expired 2 days ago
		Features:  []string{"sso"},
	}
	st := Evaluate(p, time.Now())
	if !st.Valid {
		t.Error("expected valid during grace period")
	}
	if !st.InGrace {
		t.Error("expected in grace period")
	}
	if !st.HasFeature("sso") {
		t.Error("features should work during grace period")
	}
}

func TestEvaluateExpiredBeyondGrace(t *testing.T) {
	p := &Payload{
		Edition:   "enterprise",
		ExpiresAt: time.Now().Add(-30 * 24 * time.Hour), // expired 30 days ago
		Features:  []string{"sso"},
	}
	st := Evaluate(p, time.Now())
	if st.Valid {
		t.Error("expected invalid after grace period")
	}
	if st.HasFeature("sso") {
		t.Error("features should not work after grace period")
	}
}

func TestHasFeatureInvalidLicense(t *testing.T) {
	st := Status{Loaded: true, Valid: false, Features: []string{"sso"}}
	if st.HasFeature("sso") {
		t.Error("invalid license should not have features")
	}
}

func TestCanonicalJSON(t *testing.T) {
	p := &Payload{
		Customer: "B",
		Edition:  "A",
	}
	b1, err := canonicalJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := canonicalJSON(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(b1) != string(b2) {
		t.Error("canonicalJSON should be deterministic")
	}
	// Keys should be sorted: customer before edition
	s := string(b1)
	ci := indexOf(s, `"customer"`)
	ei := indexOf(s, `"edition"`)
	if ci < 0 || ei < 0 {
		t.Fatalf("missing keys in %s", s)
	}
	if ci > ei {
		t.Errorf("keys not sorted: %s", s)
	}
}

func indexOf(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
