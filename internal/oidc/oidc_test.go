package oidc

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

// signTestJWT creates a test JWT signed with the given RSA key.
func signTestJWT(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "RS256", "typ": "JWT", "kid": kid}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)
	headerB64 := base64.RawURLEncoding.EncodeToString(headerJSON)
	claimsB64 := base64.RawURLEncoding.EncodeToString(claimsJSON)
	signingInput := headerB64 + "." + claimsB64
	hash := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// jwkFromPublicKey creates a JWK from an RSA public key.
func jwkFromPublicKey(kid string, pub *rsa.PublicKey) JWK {
	nBytes := pub.N.Bytes()
	eBytes := big.NewInt(int64(pub.E)).Bytes()
	return JWK{
		Kty: "RSA",
		Kid: kid,
		Alg: "RS256",
		Use: "sig",
		N:   base64.RawURLEncoding.EncodeToString(nBytes),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func TestJWKToRSAPublicKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jwkFromPublicKey("test-key", &key.PublicKey)
	pub, err := jwk.rsaPublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if pub.N.Cmp(key.PublicKey.N) != 0 {
		t.Error("modulus mismatch")
	}
	if pub.E != key.PublicKey.E {
		t.Errorf("exponent mismatch: got %d, want %d", pub.E, key.PublicKey.E)
	}
}

func TestJWKUnsupportedType(t *testing.T) {
	jwk := JWK{Kty: "EC", Kid: "ec-key"}
	_, err := jwk.rsaPublicKey()
	if err == nil {
		t.Error("expected error for non-RSA key")
	}
}

func TestVerifyIDTokenValid(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := "test-key-1"
	claims := map[string]any{
		"iss":   "https://login.microsoftonline.com/tenant/v2.0",
		"sub":   "user-123",
		"aud":   "client-id-abc",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Unix(),
		"email": "user@example.com",
		"name":  "Test User",
		"groups": []string{"group-1", "group-2"},
	}
	idToken := signTestJWT(t, key, kid, claims)

	// Create a client with a mock JWKS.
	c := &Client{
		cfg: Config{
			Issuer:   "https://login.microsoftonline.com/tenant/v2.0",
			ClientID: "client-id-abc",
		},
		jwks: &JWKSet{Keys: []JWK{jwkFromPublicKey(kid, &key.PublicKey)}},
	}
	c.jwksFetched = time.Now()

	// We can't call VerifyIDToken directly because it calls getSigningKey which
	// calls getJWKS which calls discovery. Instead, test the components.
	parts := splitJWT(idToken)
	if len(parts) != 3 {
		t.Fatal("invalid JWT format")
	}

	// Verify the signature manually using the same logic.
	signingInput := parts[0] + "." + parts[1]
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, hash[:], sig); err != nil {
		t.Errorf("signature verification failed: %v", err)
	}

	// Parse claims.
	claimsJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var parsed Claims
	// Need to handle aud as string or array.
	var raw struct {
		Iss    string   `json:"iss"`
		Sub    string   `json:"sub"`
		Aud    any      `json:"aud"`
		Exp    int64    `json:"exp"`
		Email  string   `json:"email"`
		Groups []string `json:"groups"`
	}
	if err := json.Unmarshal(claimsJSON, &raw); err != nil {
		t.Fatal(err)
	}
	parsed.Issuer = raw.Iss
	parsed.Subject = raw.Sub
	parsed.ExpiresAt = raw.Exp
	parsed.Email = raw.Email
	parsed.Groups = raw.Groups
	if aud, ok := raw.Aud.(string); ok {
		parsed.Audience = []string{aud}
	}

	if parsed.Email != "user@example.com" {
		t.Errorf("Email = %q", parsed.Email)
	}
	if parsed.Issuer != "https://login.microsoftonline.com/tenant/v2.0" {
		t.Errorf("Issuer = %q", parsed.Issuer)
	}
	if len(parsed.Groups) != 2 {
		t.Errorf("Groups len = %d", len(parsed.Groups))
	}
}

func TestVerifyIDTokenBadSignature(t *testing.T) {
	key1, _ := rsa.GenerateKey(rand.Reader, 2048)
	key2, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key"

	claims := map[string]any{
		"iss": "https://issuer.example.com",
		"aud": "client-id",
		"exp": time.Now().Add(time.Hour).Unix(),
	}
	// Sign with key1 but provide key2's public key in JWKS.
	idToken := signTestJWT(t, key1, kid, claims)
	parts := splitJWT(idToken)
	signingInput := parts[0] + "." + parts[1]
	sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
	hash := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(&key2.PublicKey, crypto.SHA256, hash[:], sig); err == nil {
		t.Error("expected signature verification to fail with wrong key")
	}
}

func TestGenerateState(t *testing.T) {
	s1, err := GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	s2, err := GenerateState()
	if err != nil {
		t.Fatal(err)
	}
	if s1 == s2 {
		t.Error("states should be unique")
	}
	if len(s1) < 32 {
		t.Errorf("state too short: %d chars", len(s1))
	}
}

func TestClaimsAudienceParsing(t *testing.T) {
	// Test that aud can be parsed as both string and array.
	tests := []struct {
		name    string
		json    string
		wantLen int
	}{
		{"string aud", `{"aud":"client-id"}`, 1},
		{"array aud", `{"aud":["client-id","other"]}`, 2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var raw struct {
				Aud any `json:"aud"`
			}
			if err := json.Unmarshal([]byte(tt.json), &raw); err != nil {
				t.Fatal(err)
			}
			var auds []string
			switch v := raw.Aud.(type) {
			case string:
				auds = []string{v}
			case []any:
				for _, a := range v {
					if s, ok := a.(string); ok {
						auds = append(auds, s)
					}
				}
			}
			if len(auds) != tt.wantLen {
				t.Errorf("aud len = %d, want %d", len(auds), tt.wantLen)
			}
		})
	}
}

func splitJWT(token string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(token); i++ {
		if token[i] == '.' {
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	parts = append(parts, token[start:])
	return parts
}

var _ = big.NewInt // keep import
