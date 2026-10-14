// Package oidc implements a minimal OpenID Connect client (authorization code
// flow with PKCE) using only the Go standard library. It validates ID tokens
// (RS256 signature via JWKS, issuer, audience, expiry) and extracts claims.
package oidc

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Config holds the OIDC client configuration.
type Config struct {
	Issuer       string // e.g. https://login.microsoftonline.com/{tenant}/v2.0
	ClientID     string
	ClientSecret string
	RedirectURL  string // e.g. https://app.example.com/api/auth/sso/callback
	Scopes       []string
}

// Client is an OIDC relying party.
type Client struct {
	cfg        Config
	httpClient *http.Client

	mu          sync.RWMutex
	jwks        *JWKSet
	jwksFetched time.Time
}

// NewClient creates an OIDC client.
func NewClient(cfg Config) *Client {
	return &Client{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 15 * time.Second},
	}
}

// DiscoveryDoc is the subset of the OIDC discovery document we need.
type DiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
	UserinfoEndpoint      string `json:"userinfo_endpoint"`
}

// discovery fetches the provider's discovery document.
func (c *Client) discovery(ctx context.Context) (*DiscoveryDoc, error) {
	wellKnown := strings.TrimRight(c.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, "GET", wellKnown, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: discovery fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: discovery returned %d", resp.StatusCode)
	}
	var doc DiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, fmt.Errorf("oidc: discovery parse: %w", err)
	}
	return &doc, nil
}

// AuthURL builds the authorization endpoint URL with PKCE.
// Returns the URL and the code verifier (to be stored in the session/state).
func (c *Client) AuthURL(ctx context.Context, state string) (authURL string, codeVerifier string, err error) {
	doc, err := c.discovery(ctx)
	if err != nil {
		return "", "", err
	}

	// PKCE: code_verifier is 43-128 chars, base64url of 32-96 random bytes.
	verifierBytes := make([]byte, 32)
	if _, err := rand.Read(verifierBytes); err != nil {
		return "", "", err
	}
	codeVerifier = base64.RawURLEncoding.EncodeToString(verifierBytes)
	sum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sum[:])

	scopes := c.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}

	q := url.Values{}
	q.Set("client_id", c.cfg.ClientID)
	q.Set("response_type", "code")
	q.Set("redirect_uri", c.cfg.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", codeChallenge)
	q.Set("code_challenge_method", "S256")

	return doc.AuthorizationEndpoint + "?" + q.Encode(), codeVerifier, nil
}

// TokenResponse is the token endpoint response.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
	RefreshToken string `json:"refresh_token"`
}

// Exchange trades an authorization code for tokens.
func (c *Client) Exchange(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	doc, err := c.discovery(ctx)
	if err != nil {
		return nil, err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", c.cfg.RedirectURL)
	form.Set("client_id", c.cfg.ClientID)
	form.Set("client_secret", c.cfg.ClientSecret)
	form.Set("code_verifier", codeVerifier)

	req, err := http.NewRequestWithContext(ctx, "POST", doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: token exchange: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: token exchange returned %d: %s", resp.StatusCode, string(body))
	}
	var tr TokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("oidc: token response parse: %w", err)
	}
	return &tr, nil
}

// Claims holds the validated ID token claims we care about.
type Claims struct {
	Issuer   string   `json:"iss"`
	Subject  string   `json:"sub"`
	Audience []string `json:"aud"` // aud can be string or array
	ExpiresAt int64   `json:"exp"`
	IssuedAt  int64   `json:"iat"`
	Email    string   `json:"email"`
	Name     string   `json:"name"`
	Groups   []string `json:"groups"` // Entra ID groups claim (optional)
}

// VerifyIDToken validates an ID token: RS256 signature via JWKS, issuer,
// audience, and expiry. Returns the validated claims.
func (c *Client) VerifyIDToken(ctx context.Context, idToken string) (*Claims, error) {
	// Parse JWT: header.payload.signature
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("oidc: invalid ID token format")
	}

	// Decode header to get alg and kid.
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return nil, fmt.Errorf("oidc: parse header: %w", err)
	}
	if header.Alg != "RS256" {
		return nil, fmt.Errorf("oidc: unsupported alg %q (only RS256)", header.Alg)
	}

	// Verify signature using JWKS.
	signingInput := parts[0] + "." + parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode signature: %w", err)
	}

	pubKey, err := c.getSigningKey(ctx, header.Kid)
	if err != nil {
		return nil, err
	}

	hash := sha256.Sum256([]byte(signingInput))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], sig); err != nil {
		return nil, fmt.Errorf("oidc: signature verification failed: %w", err)
	}

	// Decode and validate claims.
	claimsJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("oidc: decode claims: %w", err)
	}
	var rawClaims struct {
		Iss      string      `json:"iss"`
		Sub      string      `json:"sub"`
		Aud      any         `json:"aud"` // string or []string
		Exp      int64       `json:"exp"`
		Iat      int64       `json:"iat"`
		Email    string      `json:"email"`
		Name     string      `json:"name"`
		Groups   []string    `json:"groups"`
	}
	if err := json.Unmarshal(claimsJSON, &rawClaims); err != nil {
		return nil, fmt.Errorf("oidc: parse claims: %w", err)
	}

	claims := &Claims{
		Issuer:    rawClaims.Iss,
		Subject:   rawClaims.Sub,
		ExpiresAt: rawClaims.Exp,
		IssuedAt:  rawClaims.Iat,
		Email:     rawClaims.Email,
		Name:      rawClaims.Name,
		Groups:    rawClaims.Groups,
	}
	// aud can be a string or an array.
	switch aud := rawClaims.Aud.(type) {
	case string:
		claims.Audience = []string{aud}
	case []any:
		for _, a := range aud {
			if s, ok := a.(string); ok {
				claims.Audience = append(claims.Audience, s)
			}
		}
	}

	// Validate issuer.
	if claims.Issuer != c.cfg.Issuer {
		return nil, fmt.Errorf("oidc: issuer mismatch: got %q, want %q", claims.Issuer, c.cfg.Issuer)
	}
	// Validate audience contains our client ID.
	found := false
	for _, a := range claims.Audience {
		if a == c.cfg.ClientID {
			found = true
			break
		}
	}
	if !found {
		return nil, fmt.Errorf("oidc: audience mismatch: client_id %q not in %v", c.cfg.ClientID, claims.Audience)
	}
	// Validate expiry.
	if time.Now().Unix() > claims.ExpiresAt {
		return nil, errors.New("oidc: ID token expired")
	}

	return claims, nil
}

// JWKSet is a JSON Web Key Set.
type JWKSet struct {
	Keys []JWK `json:"keys"`
}

// JWK is a JSON Web Key (RSA public key).
type JWK struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"` // RSA modulus (base64url)
	E   string `json:"e"` // RSA exponent (base64url)
}

// rsaPublicKey converts a JWK to an *rsa.PublicKey.
func (j *JWK) rsaPublicKey() (*rsa.PublicKey, error) {
	if j.Kty != "RSA" {
		return nil, fmt.Errorf("oidc: unsupported key type %q", j.Kty)
	}
	nBytes, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode modulus: %w", err)
	}
	eBytes, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil {
		return nil, fmt.Errorf("oidc: decode exponent: %w", err)
	}
	n := new(big.Int).SetBytes(nBytes)
	// Exponent is typically 65537 (AQAB in base64url).
	e := 0
	for _, b := range eBytes {
		e = e<<8 | int(b)
	}
	return &rsa.PublicKey{N: n, E: e}, nil
}

// getSigningKey fetches the JWKS (cached for 1 hour) and returns the RSA
// public key matching kid.
func (c *Client) getSigningKey(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	jwks, err := c.getJWKS(ctx)
	if err != nil {
		return nil, err
	}
	for i := range jwks.Keys {
		if jwks.Keys[i].Kid == kid {
			return jwks.Keys[i].rsaPublicKey()
		}
	}
	return nil, fmt.Errorf("oidc: no key found for kid %q", kid)
}

// getJWKS fetches the JWKS, caching for 1 hour.
func (c *Client) getJWKS(ctx context.Context) (*JWKSet, error) {
	c.mu.RLock()
	if c.jwks != nil && time.Since(c.jwksFetched) < time.Hour {
		jwks := c.jwks
		c.mu.RUnlock()
		return jwks, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	// Double-check after acquiring write lock.
	if c.jwks != nil && time.Since(c.jwksFetched) < time.Hour {
		return c.jwks, nil
	}

	doc, err := c.discovery(ctx)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "GET", doc.JWKSURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc: jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc: jwks returned %d", resp.StatusCode)
	}
	var jwks JWKSet
	if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
		return nil, fmt.Errorf("oidc: jwks parse: %w", err)
	}
	c.jwks = &jwks
	c.jwksFetched = time.Now()
	return &jwks, nil
}

// GenerateState creates a random state parameter for CSRF protection.
func GenerateState() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
