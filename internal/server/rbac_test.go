package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/license"
)

// testVendorKeys installs a throwaway vendor key pair (once per test run) so
// enterprise integration tests can issue licenses without the real vendor
// private key.
var (
	testVendorOnce sync.Once
	testVendorPriv ed25519.PrivateKey
)

func testVendorKeys(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	testVendorOnce.Do(func() {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			panic(err)
		}
		license.SetVendorPublicKeyForTest(pub)
		testVendorPriv = priv
	})
	return testVendorPriv
}

// allEnterpriseFeatures lists every license-gated feature used across the
// enterprise integration tests.
var allEnterpriseFeatures = []string{
	"sso", "personal_keys", "admin_roles", "inventory", "posture", "redteam",
	"nl_policies", "intent", "alerts", "compliance",
	"qos_reservations", "upstream_budgets", "tier_management",
}

// issueTestLicense signs an enterprise license with the given features using
// the test vendor key.
func issueTestLicense(t *testing.T, features ...string) string {
	t.Helper()
	lic, err := license.Sign(&license.Payload{
		Customer:      "Integration Test Inc",
		CustomerEmail: "it@test.example",
		Edition:       "enterprise",
		IssuedAt:      time.Now().UTC(),
		ExpiresAt:     time.Now().Add(365 * 24 * time.Hour).UTC(),
		Features:      features,
	}, testVendorKeys(t))
	if err != nil {
		t.Fatalf("sign test license: %v", err)
	}
	return lic
}

// setupLicensedIntegrationTest is setupIntegrationTest with a full-feature
// enterprise license attached.
func setupLicensedIntegrationTest(t *testing.T) (*httptest.Server, *http.Client, string) {
	t.Helper()
	return setupIntegrationTestWithCfg(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
		License:       issueTestLicense(t, allEnterpriseFeatures...),
	})
}

// loginAs returns an HTTP client holding an authenticated admin session for
// the given credentials.
func loginAs(t *testing.T, baseURL, username, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookie jar: %v", err)
	}
	client := &http.Client{
		Jar:     jar,
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // don't follow redirects
		},
	}
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	resp, err := client.Post(baseURL+"/api/admin/login", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("login %s: %v", username, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login %s: status %d", username, resp.StatusCode)
	}
	return client
}

// TestIntegrationAdminsAPIOssGated verifies the admin-management API is gated
// behind the enterprise `admin_roles` feature (402 without a license).
func TestIntegrationAdminsAPIOssGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "GET", "/api/admin/admins", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("GET /api/admin/admins without license: status %d, want 402", resp.StatusCode)
	}

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "x", "password": "y", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("POST /api/admin/admins without license: status %d, want 402", resp.StatusCode)
	}

	// Unauthenticated requests are rejected before the license check.
	anon := &http.Client{Timeout: 10 * time.Second}
	resp, err := anon.Get(baseURL + "/api/admin/admins")
	if err != nil {
		t.Fatalf("anon request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated GET /api/admin/admins: status %d, want 401", resp.StatusCode)
	}
}

// TestIntegrationRBACRoles verifies role enforcement (v3 M1): viewer is
// read-only, operator manages teams/keys but not upstreams or admins, admin
// manages everything. Also covers self-lockout protection and password reset
// session invalidation.
func TestIntegrationRBACRoles(t *testing.T) {
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Sanity: the license is loaded and valid.
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/license", nil)
	var licResp struct {
		Loaded   bool     `json:"loaded"`
		Valid    bool     `json:"valid"`
		Edition  string   `json:"edition"`
		Features []string `json:"features"`
	}
	decodeRespJSON(t, resp, &licResp)
	if !licResp.Loaded || !licResp.Valid || licResp.Edition != "enterprise" {
		t.Fatalf("license status = %+v, want loaded+valid enterprise", licResp)
	}

	// The bootstrap admin has the admin role.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/me", nil)
	var me struct {
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	decodeRespJSON(t, resp, &me)
	if me.Username != "testadmin" || me.Role != "admin" {
		t.Errorf("me = %+v, want testadmin/admin", me)
	}

	// List admins: exactly the bootstrap admin.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/admins", nil)
	var admins []struct {
		ID       int64  `json:"id"`
		Username string `json:"username"`
		Role     string `json:"role"`
	}
	decodeRespJSON(t, resp, &admins)
	if len(admins) != 1 || admins[0].Username != "testadmin" || admins[0].Role != "admin" {
		t.Fatalf("admins = %+v, want exactly the bootstrap admin with role admin", admins)
	}

	// Create a viewer and an operator.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "vera", "password": "viewerpass1", "role": "viewer",
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create viewer: status %d, body %s", resp.StatusCode, body)
	}
	var vera struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &vera)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "ollie", "password": "operatorpass1", "role": "operator",
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create operator: status %d, body %s", resp.StatusCode, body)
	}
	var ollie struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &ollie)

	// Role defaults to viewer when omitted.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "dana", "password": "danapass123",
	})
	var dana struct {
		ID   int64  `json:"id"`
		Role string `json:"role"`
	}
	decodeRespJSON(t, resp, &dana)
	if dana.Role != "viewer" {
		t.Errorf("default role = %q, want viewer", dana.Role)
	}

	// Invalid role → 400; duplicate username → 409.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "bad", "password": "pass12345", "role": "superuser",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid role: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "vera", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate username: status %d, want 409", resp.StatusCode)
	}

	viewerClient := loginAs(t, baseURL, "vera", "viewerpass1")
	operatorClient := loginAs(t, baseURL, "ollie", "operatorpass1")

	// viewer: reads allowed, writes and admin management forbidden.
	resp = doJSON(t, viewerClient, baseURL, "GET", "/api/admin/upstreams", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("viewer GET upstreams: status %d, want 200", resp.StatusCode)
	}
	resp = doJSON(t, viewerClient, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "nope"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST teams: status %d, want 403", resp.StatusCode)
	}
	resp = doJSON(t, viewerClient, baseURL, "GET", "/api/admin/admins", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer GET admins: status %d, want 403", resp.StatusCode)
	}

	// operator: team writes allowed; upstream writes and admin management
	// forbidden.
	resp = doJSON(t, operatorClient, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "op-team"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Errorf("operator POST teams: status %d, want 201", resp.StatusCode)
	}
	resp = doJSON(t, operatorClient, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "nope", "base_url": "http://localhost:1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("operator POST upstreams: status %d, want 403", resp.StatusCode)
	}
	resp = doJSON(t, operatorClient, baseURL, "POST", "/api/admin/admins", map[string]any{
		"username": "nope", "password": "pass12345",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("operator POST admins: status %d, want 403", resp.StatusCode)
	}

	// Promote vera to operator; the role is reloaded per request, so her
	// existing session gains operator rights immediately.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/admins/%d", vera.ID), map[string]any{"role": "operator"})
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("PATCH admin role: status %d, body %s", resp.StatusCode, body)
	}
	var patched struct {
		Role string `json:"role"`
	}
	decodeRespJSON(t, resp, &patched)
	if patched.Role != "operator" {
		t.Errorf("patched role = %q, want operator", patched.Role)
	}
	resp = doJSON(t, viewerClient, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "vera-team"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Errorf("promoted operator POST teams: status %d, want 201", resp.StatusCode)
	}

	// Self-lockout protection: no self role change, no self delete.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/admins/%d", admins[0].ID), map[string]any{"role": "viewer"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("self role change: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/admins/%d", admins[0].ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("self delete: status %d, want 400", resp.StatusCode)
	}

	// Password reset invalidates the target's sessions.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/admins/%d/password", ollie.ID), map[string]any{
		"password": "newoperatorpass1",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("set password: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, operatorClient, baseURL, "GET", "/api/admin/admins", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old session after password reset: status %d, want 401", resp.StatusCode)
	}
	relogged := loginAs(t, baseURL, "ollie", "newoperatorpass1")
	resp = doJSON(t, relogged, baseURL, "GET", "/api/admin/me", nil)
	var me2 struct {
		Role string `json:"role"`
	}
	decodeRespJSON(t, resp, &me2)
	if me2.Role != "operator" {
		t.Errorf("re-logged role = %q, want operator", me2.Role)
	}

	// Delete admins: dana and vera first, then the last-admin guard fires.
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/admins/%d", dana.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete dana: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/admins/%d", vera.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete vera: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/admins/%d", ollie.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete ollie: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/admins/%d", admins[0].ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("delete last admin: status %d, want 400", resp.StatusCode)
	}

	// Final state: exactly one admin remains.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/admins", nil)
	var remaining []struct {
		Username string `json:"username"`
	}
	decodeRespJSON(t, resp, &remaining)
	if len(remaining) != 1 || remaining[0].Username != "testadmin" {
		t.Errorf("remaining admins = %+v, want [testadmin]", remaining)
	}
}
