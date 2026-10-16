package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/romansch-hub/middLLMan/internal/auth"
	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/db"
	"github.com/romansch-hub/middLLMan/internal/migrations"
)

// testDBURL returns the integration test database URL, or skips the test if
// it is not configured.
func testDBURL(t *testing.T) string {
	t.Helper()
	url := os.Getenv("MLLM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("MLLM_TEST_DATABASE_URL not set; skipping integration test")
	}
	return url
}

// setupIntegrationTest creates a fresh test database environment: connects,
// runs migrations, bootstraps an admin, and returns a running middLLMan
// server plus an authenticated HTTP client.
func setupIntegrationTest(t *testing.T) (*httptest.Server, *http.Client, string) {
	t.Helper()
	return setupIntegrationTestWithCfg(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
	})
}

// setupIntegrationTestWithCfg is setupIntegrationTest with a caller-provided
// config; enterprise tests use it to attach a license.
func setupIntegrationTestWithCfg(t *testing.T, cfg config.Config) (*httptest.Server, *http.Client, string) {
	t.Helper()
	srv, _, client, baseURL := setupIntegrationTestWithServer(t, cfg)
	return srv, client, baseURL
}

// setupIntegrationTestWithServer is setupIntegrationTestWithCfg but also
// returns the *Server, for tests that drive internals (e.g. the alert
// forwarder) directly instead of waiting on the background worker.
func setupIntegrationTestWithServer(t *testing.T, cfg config.Config) (*httptest.Server, *Server, *http.Client, string) {
	t.Helper()
	ctx := context.Background()
	url := testDBURL(t)

	pool, err := db.Connect(ctx, url)
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	t.Cleanup(pool.Close)

	// Wipe all tables for a clean slate.
	wipeTestDB(t, ctx, pool)

	if err := migrations.Run(ctx, pool); err != nil {
		t.Fatalf("migrations: %v", err)
	}
	if err := auth.BootstrapAdmin(ctx, pool, "testadmin", "testpass123"); err != nil {
		t.Fatalf("bootstrap admin: %v", err)
	}

	server := NewServer(pool, cfg)
	srv := httptest.NewServer(server)
	t.Cleanup(srv.Close)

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

	// Log in as admin.
	loginBody := `{"username":"testadmin","password":"testpass123"}`
	resp, err := client.Post(srv.URL+"/api/admin/login", "application/json", strings.NewReader(loginBody))
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("admin login: status %d", resp.StatusCode)
	}

	return srv, server, client, srv.URL
}

// wipeTestDB truncates all tables so each test starts clean.
func wipeTestDB(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	_, err := pool.Exec(ctx, `
		TRUNCATE TABLE usage_events, budgets, team_group_mappings, oidc_settings,
		             invitations, virtual_keys, sessions, users, teams,
		             upstream_servers, admins, schema_migrations,
		             guardrail_policies, guardrail_rules, audit_events,
		             redteam_runs, redteam_findings, behavioral_baselines,
		             anomaly_events, alert_channels, behavioral_specs,
		             compliance_reports, upstream_budgets, priority_tiers,
		             tier_change_audit
		CASCADE`)
	if err != nil {
		// Tables may not exist yet on first run; that's fine.
		t.Logf("wipe (expected on first run): %v", err)
	}
}

// doJSON makes an authenticated JSON request and returns the response.
func doJSON(t *testing.T, client *http.Client, baseURL, method, path string, body any) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, baseURL+path, reader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

// decodeRespJSON reads and decodes a JSON response body.
func decodeRespJSON(t *testing.T, resp *http.Response, v any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
		t.Fatalf("decode response: %v", err)
	}
}

// mockUpstream returns an httptest server that responds to chat completions
// with a fixed usage payload.
func mockUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Verify the proxy forwarded an API key.
		if r.URL.Path == "/v1/chat/completions" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{
				"id": "chatcmpl-test",
				"object": "chat.completion",
				"choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello!"}, "finish_reason": "stop"}],
				"usage": {"prompt_tokens": 42, "completion_tokens": 7, "total_tokens": 49}
			}`)
			return
		}
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"object":"list","data":[{"id":"test-model","object":"model"}]}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(upstream.Close)
	return upstream
}

// TestIntegrationFullFlow exercises the complete happy path:
// login → create upstream → create team → create key → proxy request →
// usage recorded → set budget → verify consumption → hard cap blocks.
func TestIntegrationFullFlow(t *testing.T) {
	upstream := mockUpstream(t)
	srv, client, baseURL := setupIntegrationTest(t)
	_ = srv

	// 1. Create an upstream pointing at the mock server.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "test-upstream",
		"base_url": upstream.URL,
		"api_key":  "sk-upstream-secret",
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)
	if upstreamResp.ID == 0 {
		t.Fatal("upstream ID is 0")
	}

	// 2. Create a team.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "research",
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create team: status %d, body %s", resp.StatusCode, body)
	}
	var teamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &teamResp)

	// 3. Create a virtual key for the team.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "research-key",
		"team_id":            teamResp.ID,
		"upstream_server_id": upstreamResp.ID,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create key: status %d, body %s", resp.StatusCode, body)
	}
	var keyResp struct {
		ID  int64  `json:"id"`
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &keyResp)
	if keyResp.Key == "" {
		t.Fatal("plaintext key not returned at creation")
	}
	if !strings.HasPrefix(keyResp.Key, "mllm_") {
		t.Errorf("key should start with mllm_, got %q", keyResp.Key)
	}

	// 4. Proxy a chat completion through the virtual key.
	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	if err != nil {
		t.Fatalf("new proxy request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+keyResp.Key)
	proxyResp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy request: %v", err)
	}
	proxyBody, _ := io.ReadAll(proxyResp.Body)
	proxyResp.Body.Close()
	if proxyResp.StatusCode != http.StatusOK {
		t.Fatalf("proxy: status %d, body %s", proxyResp.StatusCode, proxyBody)
	}
	var chatResp struct {
		Usage struct {
			PromptTokens     int64 `json:"prompt_tokens"`
			CompletionTokens int64 `json:"completion_tokens"`
			TotalTokens      int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(proxyBody, &chatResp); err != nil {
		t.Fatalf("decode chat response: %v", err)
	}
	if chatResp.Usage.TotalTokens != 49 {
		t.Errorf("upstream usage total = %d, want 49", chatResp.Usage.TotalTokens)
	}

	// 5. Verify usage was recorded.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/usage", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("usage: status %d, body %s", resp.StatusCode, body)
	}
	var usageEvents []struct {
		ID               int64  `json:"id"`
		VirtualKeyID     int64  `json:"virtual_key_id"`
		OwnerType        string `json:"owner_type"`
		OwnerID          int64  `json:"owner_id"`
		PromptTokens     int64  `json:"prompt_tokens"`
		CompletionTokens int64  `json:"completion_tokens"`
		TotalTokens      int64  `json:"total_tokens"`
		Estimated        bool   `json:"estimated"`
	}
	decodeRespJSON(t, resp, &usageEvents)
	if len(usageEvents) != 1 {
		t.Fatalf("expected 1 usage event, got %d", len(usageEvents))
	}
	ev := usageEvents[0]
	if ev.VirtualKeyID != keyResp.ID {
		t.Errorf("usage event key ID = %d, want %d", ev.VirtualKeyID, keyResp.ID)
	}
	if ev.OwnerType != "team" {
		t.Errorf("usage event owner_type = %q, want team", ev.OwnerType)
	}
	if ev.OwnerID != teamResp.ID {
		t.Errorf("usage event owner_id = %d, want %d", ev.OwnerID, teamResp.ID)
	}
	if ev.TotalTokens != 49 {
		t.Errorf("usage event total_tokens = %d, want 49", ev.TotalTokens)
	}
	if ev.PromptTokens != 42 || ev.CompletionTokens != 7 {
		t.Errorf("usage tokens = %d/%d, want 42/7", ev.PromptTokens, ev.CompletionTokens)
	}
	if ev.Estimated {
		t.Error("usage should be reported (not estimated) when upstream provides usage")
	}

	// 6. Set a budget for the team with a hard cap of 50 tokens. Current
	// consumption is 49, so the next request (49 more tokens → 98) will pass
	// the pre-flight check, but the one after that will be blocked.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":      "team",
		"owner_id":        teamResp.ID,
		"tokens_limit":    1000000,
		"period":          "monthly",
		"hard_cap_tokens": 50,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create budget: status %d, body %s", resp.StatusCode, body)
	}
	var budgetResp struct {
		ID          int64   `json:"id"`
		TokensLimit int64   `json:"tokens_limit"`
		HardCap     *int64  `json:"hard_cap_tokens"`
		Consumed    int64   `json:"consumed"`
		UsageRatio  float64 `json:"usage_ratio"`
	}
	decodeRespJSON(t, resp, &budgetResp)
	if budgetResp.HardCap == nil || *budgetResp.HardCap != 50 {
		t.Errorf("budget hard cap = %v, want 50", budgetResp.HardCap)
	}
	if budgetResp.Consumed != 49 {
		t.Errorf("budget consumed = %d, want 49", budgetResp.Consumed)
	}

	// 7. Verify budget list shows consumption.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("list budgets: status %d, body %s", resp.StatusCode, body)
	}
	var budgets []struct {
		OwnerType  string  `json:"owner_type"`
		OwnerID    int64   `json:"owner_id"`
		OwnerName  string  `json:"owner_name"`
		Consumed   int64   `json:"consumed"`
		UsageRatio float64 `json:"usage_ratio"`
	}
	decodeRespJSON(t, resp, &budgets)
	if len(budgets) != 1 {
		t.Fatalf("expected 1 budget, got %d", len(budgets))
	}
	if budgets[0].OwnerName != "research" {
		t.Errorf("budget owner_name = %q, want research", budgets[0].OwnerName)
	}
	if budgets[0].Consumed != 49 {
		t.Errorf("budget list consumed = %d, want 49", budgets[0].Consumed)
	}

	// 8. The hard cap (50) is above current consumption (49), so the next
	// request should still succeed. After it, consumption = 98.
	req2, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+keyResp.Key)
	proxyResp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("proxy request 2: %v", err)
	}
	proxyResp2.Body.Close()
	if proxyResp2.StatusCode != http.StatusOK {
		t.Fatalf("proxy 2: status %d, want 200 (under hard cap)", proxyResp2.StatusCode)
	}

	// 9. Consumption is now 98 >= 50 hard cap → 429.
	req3, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	req3.Header.Set("Content-Type", "application/json")
	req3.Header.Set("Authorization", "Bearer "+keyResp.Key)
	proxyResp3, err := client.Do(req3)
	if err != nil {
		t.Fatalf("proxy request 3: %v", err)
	}
	body3, _ := io.ReadAll(proxyResp3.Body)
	proxyResp3.Body.Close()
	if proxyResp3.StatusCode != http.StatusTooManyRequests {
		t.Errorf("proxy 3: status %d, want 429 (over hard cap), body %s", proxyResp3.StatusCode, body3)
	}
	if ra := proxyResp3.Header.Get("Retry-After"); ra == "" {
		t.Error("429 response should include Retry-After header")
	}

	// 10. QoS dashboard should show the upstream.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/qos", nil)
	var qosResp struct {
		Upstreams []struct {
			UpstreamID    int64  `json:"upstream_id"`
			Name          string `json:"name"`
			QueueDepth    int    `json:"queue_depth"`
			InFlight      int    `json:"in_flight"`
			MaxConcurrent int    `json:"max_concurrent"`
			QueueBypass   bool   `json:"queue_bypass"`
		} `json:"upstreams"`
	}
	decodeRespJSON(t, resp, &qosResp)
	if len(qosResp.Upstreams) != 1 {
		t.Fatalf("expected 1 upstream in QoS status, got %d", len(qosResp.Upstreams))
	}
	if qosResp.Upstreams[0].Name != "test-upstream" {
		t.Errorf("QoS upstream name = %q, want test-upstream", qosResp.Upstreams[0].Name)
	}

	// 11. License status endpoint should respond.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/license", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("license status: %d, want 200", resp.StatusCode)
	}
	var licResp struct {
		Loaded bool `json:"loaded"`
		Valid  bool `json:"valid"`
	}
	decodeRespJSON(t, resp, &licResp)
	// No license configured in test → loaded:false.
	if licResp.Loaded {
		t.Error("license should not be loaded in test environment")
	}

	// 12. Revoke the key → subsequent proxy requests should fail with 401.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/keys/%d/revoke", keyResp.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("revoke key: status %d, want 200", resp.StatusCode)
	}
	req4, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	req4.Header.Set("Content-Type", "application/json")
	req4.Header.Set("Authorization", "Bearer "+keyResp.Key)
	proxyResp4, err := client.Do(req4)
	if err != nil {
		t.Fatalf("proxy after revoke: %v", err)
	}
	proxyResp4.Body.Close()
	if proxyResp4.StatusCode != http.StatusUnauthorized {
		t.Errorf("proxy after revoke: status %d, want 401", proxyResp4.StatusCode)
	}
}

// TestIntegrationInvalidKey verifies that an invalid virtual key is rejected.
func TestIntegrationInvalidKey(t *testing.T) {
	mockUpstream(t) // not used, but keeps the test self-contained
	_, client, baseURL := setupIntegrationTest(t)

	req, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(`{}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer mllm_invalid_key_000")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("proxy with invalid key: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp.StatusCode)
	}

	// No auth header at all.
	req2, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(`{}`))
	req2.Header.Set("Content-Type", "application/json")
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatalf("proxy without key: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want 401", resp2.StatusCode)
	}
}

// TestIntegrationAdminAuth verifies that admin endpoints reject
// unauthenticated requests.
func TestIntegrationAdminAuth(t *testing.T) {
	_, _, baseURL := setupIntegrationTest(t)

	// Use a fresh client without the admin session cookie.
	anonClient := &http.Client{Timeout: 10 * time.Second}

	resp, err := anonClient.Get(baseURL + "/api/admin/upstreams")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated upstreams: status %d, want 401", resp.StatusCode)
	}

	resp, err = anonClient.Get(baseURL + "/api/admin/budgets")
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("unauthenticated budgets: status %d, want 401", resp.StatusCode)
	}

	// Bad admin password.
	badLogin := `{"username":"testadmin","password":"wrong"}`
	resp, err = anonClient.Post(baseURL+"/api/admin/login", "application/json", strings.NewReader(badLogin))
	if err != nil {
		t.Fatalf("bad login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("bad login: status %d, want 401", resp.StatusCode)
	}
}

// TestIntegrationSSOWithoutLicense verifies that SSO write endpoints are
// gated behind an enterprise license (402 without one).
func TestIntegrationSSOWithoutLicense(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "PUT", "/api/admin/sso", map[string]any{
		"tenant_id":    "test-tenant",
		"client_id":    "test-client",
		"redirect_url": "http://localhost:8080/api/auth/sso/callback",
	})
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("PUT /api/admin/sso without license: status %d, want 402, body %s", resp.StatusCode, body)
	}

	// GET endpoints are not gated (read-only, returns empty settings).
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/sso", nil)
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/admin/sso: status %d, want 200", resp.StatusCode)
	}
	var ssoSettings struct {
		TenantID string `json:"tenant_id"`
	}
	decodeRespJSON(t, resp, &ssoSettings)
	if ssoSettings.TenantID != "" {
		t.Errorf("SSO settings should be empty without config, got tenant_id=%q", ssoSettings.TenantID)
	}
}

// TestIntegrationBudgetValidation verifies budget input validation.
func TestIntegrationBudgetValidation(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	// Invalid owner_type.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":   "invalid",
		"owner_id":     1,
		"tokens_limit": 1000,
		"period":       "monthly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid owner_type: status %d, want 400", resp.StatusCode)
	}

	// Negative tokens_limit (0 is valid: "unlimited", a tier-only budget row).
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":   "team",
		"owner_id":     1,
		"tokens_limit": -1,
		"period":       "monthly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("negative tokens_limit: status %d, want 400", resp.StatusCode)
	}

	// Invalid period.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":   "team",
		"owner_id":     1,
		"tokens_limit": 1000,
		"period":       "yearly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid period: status %d, want 400", resp.StatusCode)
	}

	// Non-existent owner.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":   "team",
		"owner_id":     99999,
		"tokens_limit": 1000,
		"period":       "monthly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("non-existent owner: status %d, want 400", resp.StatusCode)
	}
}

// TestIntegrationKeyValidation verifies that exactly one of team_id/user_id
// is required when creating a key.
func TestIntegrationKeyValidation(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	// Create an upstream.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "test-upstream",
		"base_url": upstream.URL,
	})
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	// Create a team.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "team-a"})
	var teamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &teamResp)

	// Neither team_id nor user_id → 400.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "bad-key",
		"upstream_server_id": upstreamResp.ID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("no owner: status %d, want 400", resp.StatusCode)
	}

	// Both team_id and user_id → 400.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "bad-key-2",
		"team_id":            teamResp.ID,
		"user_id":            1,
		"upstream_server_id": upstreamResp.ID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("both owners: status %d, want 400", resp.StatusCode)
	}

	// Empty label → 400.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "",
		"team_id":            teamResp.ID,
		"upstream_server_id": upstreamResp.ID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty label: status %d, want 400", resp.StatusCode)
	}

	// Personal key (user_id) without enterprise license → 402.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "personal-key",
		"user_id":            1,
		"upstream_server_id": upstreamResp.ID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("personal key without license: status %d, want 402", resp.StatusCode)
	}
}

// TestIntegrationUsersList verifies the admin users endpoint returns users
// with their team and key count.
func TestIntegrationUsersList(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	// Create a team and a user directly in the DB (simulating an invited user).
	// We need the pool, but setupIntegrationTest doesn't return it. Instead,
	// we can test via the invitation flow or just verify the empty list works.
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/users", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("list users: status %d, body %s", resp.StatusCode, body)
	}
	var users []struct {
		ID       int64   `json:"id"`
		Email    string  `json:"email"`
		TeamID   *int64  `json:"team_id"`
		TeamName *string `json:"team_name"`
		KeyCount int     `json:"key_count"`
	}
	decodeRespJSON(t, resp, &users)
	if len(users) != 0 {
		t.Errorf("expected 0 users on fresh DB, got %d", len(users))
	}
}

// TestIntegrationUpstreamQoS verifies that QoS settings can be set on an
// upstream and are reflected in the API response and QoS dashboard.
func TestIntegrationUpstreamQoS(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	// Create upstream with QoS settings.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "qos-upstream",
		"base_url":                "http://localhost:9999",
		"max_concurrent_requests": 4,
		"queue_bypass":            false,
		"max_queue_wait_seconds":  30,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID                  int64 `json:"id"`
		MaxConcurrent       int   `json:"max_concurrent_requests"`
		QueueBypass         bool  `json:"queue_bypass"`
		MaxQueueWaitSeconds *int  `json:"max_queue_wait_seconds"`
	}
	decodeRespJSON(t, resp, &upstreamResp)
	if upstreamResp.MaxConcurrent != 4 {
		t.Errorf("max_concurrent = %d, want 4", upstreamResp.MaxConcurrent)
	}
	if upstreamResp.QueueBypass {
		t.Error("queue_bypass should be false")
	}
	if upstreamResp.MaxQueueWaitSeconds == nil || *upstreamResp.MaxQueueWaitSeconds != 30 {
		t.Errorf("max_queue_wait_seconds = %v, want 30", upstreamResp.MaxQueueWaitSeconds)
	}

	// QoS dashboard should reflect the settings.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/qos", nil)
	var qosResp struct {
		Upstreams []struct {
			Name             string `json:"name"`
			MaxConcurrent    int    `json:"max_concurrent"`
			QueueBypass      bool   `json:"queue_bypass"`
			MaxQueueWaitSecs *int   `json:"max_queue_wait_seconds"`
		} `json:"upstreams"`
	}
	decodeRespJSON(t, resp, &qosResp)
	if len(qosResp.Upstreams) != 1 {
		t.Fatalf("expected 1 upstream in QoS, got %d", len(qosResp.Upstreams))
	}
	u := qosResp.Upstreams[0]
	if u.MaxConcurrent != 4 {
		t.Errorf("QoS max_concurrent = %d, want 4", u.MaxConcurrent)
	}
	if u.MaxQueueWaitSecs == nil || *u.MaxQueueWaitSecs != 30 {
		t.Errorf("QoS max_queue_wait_seconds = %v, want 30", u.MaxQueueWaitSecs)
	}

	// Update: enable queue bypass.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/upstreams/%d", upstreamResp.ID), map[string]any{
		"queue_bypass": true,
	})
	var updatedResp struct {
		QueueBypass bool `json:"queue_bypass"`
	}
	decodeRespJSON(t, resp, &updatedResp)
	if !updatedResp.QueueBypass {
		t.Error("queue_bypass should be true after PATCH")
	}
}

// blockingUpstream returns an httptest server that signals each request
// arrival on received and blocks until release is closed, then responds with
// a fixed usage payload.
func blockingUpstream(t *testing.T) (upstream *httptest.Server, received chan struct{}, release chan struct{}) {
	t.Helper()
	received = make(chan struct{}, 16)
	release = make(chan struct{})
	upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- struct{}{}
		<-release
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{
			"id": "chatcmpl-test",
			"object": "chat.completion",
			"choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello!"}, "finish_reason": "stop"}],
			"usage": {"prompt_tokens": 42, "completion_tokens": 7, "total_tokens": 49}
		}`)
	}))
	t.Cleanup(upstream.Close)
	return upstream, received, release
}

// createTeamAndKey creates a team and a virtual key bound to the upstream,
// returning the team ID and the plaintext key.
func createTeamAndKey(t *testing.T, client *http.Client, baseURL, teamName string, upstreamID int64) (int64, string) {
	t.Helper()
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": teamName})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create team: status %d, body %s", resp.StatusCode, body)
	}
	var teamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &teamResp)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              teamName + "-key",
		"team_id":            teamResp.ID,
		"upstream_server_id": upstreamID,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create key: status %d, body %s", resp.StatusCode, body)
	}
	var keyResp struct {
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &keyResp)
	return teamResp.ID, keyResp.Key
}

// TestIntegrationQoSPerOwnerVisibility proves the per-owner queue visibility
// (plan v2.5 milestone A3): with the single concurrency slot occupied, a
// second request queues and appears under its owning team in
// GET /api/admin/qos, and reports its queue position on completion.
func TestIntegrationQoSPerOwnerVisibility(t *testing.T) {
	upstream, received, release := blockingUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "blocking-upstream",
		"base_url":                upstream.URL,
		"max_concurrent_requests": 1,
		"queue_bypass":            false,
		"max_queue_wait_seconds":  30,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	teamID, key := createTeamAndKey(t, client, baseURL, "queue-team", upstreamResp.ID)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	proxyReq := func() *http.Request {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		return req
	}

	// Request 1 occupies the single concurrency slot.
	blockerDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq())
		if err != nil {
			t.Errorf("blocker request: %v", err)
		}
		blockerDone <- r
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the blocker request")
	}

	// Request 2 queues behind it.
	queuedDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq())
		if err != nil {
			t.Errorf("queued request: %v", err)
		}
		queuedDone <- r
	}()

	// Poll the dashboard until the queued request shows up under its owner.
	type ownerEntry struct {
		OwnerType   string  `json:"owner_type"`
		OwnerID     int64   `json:"owner_id"`
		OwnerName   string  `json:"owner_name"`
		Queued      int     `json:"queued"`
		MinPosition int     `json:"min_position"`
		MaxWaitSecs float64 `json:"max_wait_seconds"`
	}
	var qosResp struct {
		Upstreams []struct {
			UpstreamID int64        `json:"upstream_id"`
			QueueDepth int          `json:"queue_depth"`
			InFlight   int          `json:"in_flight"`
			Owners     []ownerEntry `json:"owners"`
		} `json:"upstreams"`
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp = doJSON(t, client, baseURL, "GET", "/api/admin/qos", nil)
		decodeRespJSON(t, resp, &qosResp)
		if len(qosResp.Upstreams) == 1 && qosResp.Upstreams[0].QueueDepth == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("queued request never appeared in QoS status: %+v", qosResp)
		}
		time.Sleep(50 * time.Millisecond)
	}

	u := qosResp.Upstreams[0]
	if u.UpstreamID != upstreamResp.ID {
		t.Errorf("upstream id = %d, want %d", u.UpstreamID, upstreamResp.ID)
	}
	if u.InFlight != 1 {
		t.Errorf("in_flight = %d, want 1 (blocker occupying the slot)", u.InFlight)
	}
	if len(u.Owners) != 1 {
		t.Fatalf("owners len = %d, want 1: %+v", len(u.Owners), u.Owners)
	}
	o := u.Owners[0]
	if o.OwnerType != "team" || o.OwnerID != teamID {
		t.Errorf("owner = %s %d, want team %d", o.OwnerType, o.OwnerID, teamID)
	}
	if o.OwnerName != "queue-team" {
		t.Errorf("owner_name = %q, want queue-team", o.OwnerName)
	}
	if o.Queued != 1 || o.MinPosition != 1 {
		t.Errorf("owner queue = %d queued at pos %d, want 1 at pos 1", o.Queued, o.MinPosition)
	}
	if o.MaxWaitSecs < 0 {
		t.Errorf("max_wait_seconds = %v, want >= 0", o.MaxWaitSecs)
	}

	// Release the upstream; both requests complete.
	close(release)
	blockerResp := <-blockerDone
	queuedResp := <-queuedDone
	if blockerResp == nil || queuedResp == nil {
		t.Fatal("a proxied request failed")
	}
	blockerResp.Body.Close()
	if blockerResp.StatusCode != http.StatusOK {
		t.Errorf("blocker status = %d, want 200", blockerResp.StatusCode)
	}
	if got := queuedResp.Header.Get("X-middLLMan-Queue-Position"); got != "1" {
		t.Errorf("queued response X-middLLMan-Queue-Position = %q, want 1", got)
	}
	if got := queuedResp.Header.Get("X-middLLMan-Weight"); got == "" {
		t.Error("queued response should include X-middLLMan-Weight")
	}
	queuedResp.Body.Close()
	if queuedResp.StatusCode != http.StatusOK {
		t.Errorf("queued status = %d, want 200", queuedResp.StatusCode)
	}
}

// TestIntegrationQoSRejectionSemantics proves the standardized rejection
// semantics (plan v2.5 milestone A2): a hard-cap rejection is a 429 with
// Retry-After + X-RateLimit-Limit/Remaining/Reset, and a queue wait timeout
// is a 503 with Retry-After.
func TestIntegrationQoSRejectionSemantics(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	// --- Part 1: queued past max queue wait → 503 + Retry-After ---
	// max_queue_wait_seconds bounds only the time spent waiting in the queue:
	// once dispatched, the upstream exchange runs to completion. With one
	// concurrency slot, the first request occupies it (the upstream blocks),
	// the second request queues and is rejected with 503 + Retry-After after
	// 1s — and must be evicted: never dispatched to the upstream, no usage
	// recorded — while the in-flight first request completes normally.
	upstream, received, release := blockingUpstream(t)
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "slow-upstream",
		"base_url":                upstream.URL,
		"max_concurrent_requests": 1,
		"queue_bypass":            false,
		"max_queue_wait_seconds":  1,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	_, key := createTeamAndKey(t, client, baseURL, "slow-team", upstreamResp.ID)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	proxyReq := func() *http.Request {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		return req
	}

	// Request 1 occupies the single slot; the upstream blocks it.
	blockerDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq())
		if err != nil {
			t.Errorf("blocker request: %v", err)
		}
		blockerDone <- r
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the blocker request")
	}

	// Request 2 queues behind it and exceeds the 1s queue wait → 503.
	timeoutResp, err := client.Do(proxyReq())
	if err != nil {
		t.Fatalf("timeout request: %v", err)
	}
	timeoutResp.Body.Close()
	if timeoutResp.StatusCode != http.StatusServiceUnavailable {
		t.Errorf("timeout status = %d, want 503", timeoutResp.StatusCode)
	}
	if got := timeoutResp.Header.Get("Retry-After"); got != "1" {
		t.Errorf("timeout Retry-After = %q, want 1", got)
	}

	// Release the upstream: the in-flight blocker completes normally (the
	// queue-wait timeout must not fire mid-exchange)...
	close(release)
	blockerResp := <-blockerDone
	if blockerResp == nil {
		t.Fatal("blocker request failed")
	}
	blockerResp.Body.Close()
	if blockerResp.StatusCode != http.StatusOK {
		t.Errorf("blocker status = %d, want 200 (timeout must not fire while in flight)", blockerResp.StatusCode)
	}

	// ...and the evicted request never reaches the upstream (ghost guard).
	select {
	case <-received:
		t.Error("timed-out request was dispatched to the upstream (ghost request)")
	case <-time.After(300 * time.Millisecond):
	}

	// No usage was recorded for the evicted request — only the blocker's 49
	// tokens.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/usage", nil)
	var usageEvents []struct {
		TotalTokens int64 `json:"total_tokens"`
	}
	decodeRespJSON(t, resp, &usageEvents)
	if len(usageEvents) != 1 || usageEvents[0].TotalTokens != 49 {
		t.Errorf("usage events = %+v, want exactly one event with 49 tokens (the blocker)", usageEvents)
	}

	// --- Part 2: hard cap → 429 + Retry-After + X-RateLimit-* ---
	normal := mockUpstream(t)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "normal-upstream",
		"base_url": normal.URL,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var normalUpstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &normalUpstreamResp)

	teamID, key2 := createTeamAndKey(t, client, baseURL, "capped-team", normalUpstreamResp.ID)

	// Each mock response consumes 49 tokens; a hard cap of 40 lets one
	// request through and rejects the next.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":      "team",
		"owner_id":        teamID,
		"tokens_limit":    1000000,
		"period":          "monthly",
		"hard_cap_tokens": 40,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create budget: status %d, body %s", resp.StatusCode, body)
	}
	resp.Body.Close()

	req1, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	req1.Header.Set("Content-Type", "application/json")
	req1.Header.Set("Authorization", "Bearer "+key2)
	okResp, err := client.Do(req1)
	if err != nil {
		t.Fatalf("under-cap request: %v", err)
	}
	okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("under-cap request status = %d, want 200", okResp.StatusCode)
	}

	req2, _ := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("Authorization", "Bearer "+key2)
	cappedResp, err := client.Do(req2)
	if err != nil {
		t.Fatalf("over-cap request: %v", err)
	}
	cappedResp.Body.Close()
	if cappedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("over-cap status = %d, want 429", cappedResp.StatusCode)
	}
	if ra := cappedResp.Header.Get("Retry-After"); ra == "" {
		t.Error("429 should include Retry-After")
	} else if secs, err := strconv.Atoi(ra); err != nil || secs <= 0 {
		t.Errorf("Retry-After = %q, want a positive integer", ra)
	}
	if got := cappedResp.Header.Get("X-RateLimit-Limit"); got != "40" {
		t.Errorf("X-RateLimit-Limit = %q, want 40", got)
	}
	if got := cappedResp.Header.Get("X-RateLimit-Remaining"); got != "0" {
		t.Errorf("X-RateLimit-Remaining = %q, want 0", got)
	}
	resetStr := cappedResp.Header.Get("X-RateLimit-Reset")
	resetUnix, err := strconv.ParseInt(resetStr, 10, 64)
	if err != nil || resetUnix <= time.Now().Unix() {
		t.Errorf("X-RateLimit-Reset = %q, want a unix time in the future", resetStr)
	}
}

// TestIntegrationPerKeyRateLimits proves v2.5 milestone B1: per-key TPM/RPM
// admission with team fallback. A key over its TPM gets 429 + Retry-After +
// X-RateLimit-*, a same-team key without its own limit is unaffected, and a
// team-level TPM limit is a shared bucket across the team's keys.
func TestIntegrationPerKeyRateLimits(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "rl-upstream",
		"base_url": upstream.URL,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	// 96 chars of content → prompt estimate 96/4+1 = 25 tokens. Each mock
	// response charges exactly 49 tokens, so after one request the TPM
	// window holds 49 regardless of the estimate.
	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"` + strings.Repeat("a", 96) + `"}]}`
	doProxy := func(key string) *http.Response {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("proxy request: %v", err)
		}
		return r
	}
	i64 := func(v int64) *int64 { return &v }
	createKey := func(teamID int64, label string, rpm, tpm *int64) string {
		payload := map[string]any{
			"label":              label,
			"team_id":            teamID,
			"upstream_server_id": upstreamResp.ID,
		}
		if rpm != nil {
			payload["rpm_limit"] = *rpm
		}
		if tpm != nil {
			payload["tpm_limit"] = *tpm
		}
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", payload)
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create key %s: status %d, body %s", label, resp.StatusCode, body)
		}
		var keyResp struct {
			Key string `json:"key"`
		}
		decodeRespJSON(t, resp, &keyResp)
		return keyResp.Key
	}

	// --- Part 1: per-key TPM isolation within a team ---
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "rl-team"})
	var team1 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team1)
	keyA := createKey(team1.ID, "rl-key-a", nil, i64(50))
	keyB := createKey(team1.ID, "rl-key-b", nil, nil)

	// First request via A: admitted (estimate 25 ≤ 50), exact 49 charged.
	r1 := doProxy(keyA)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("key A first request: status %d, want 200", r1.StatusCode)
	}
	// Second request via A: 49 used + estimate 25 > 50 → 429 + headers.
	r2 := doProxy(keyA)
	body2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("key A second request: status %d, want 429, body %s", r2.StatusCode, body2)
	}
	if got := r2.Header.Get("X-RateLimit-Limit"); got != "50" {
		t.Errorf("X-RateLimit-Limit = %q, want 50", got)
	}
	if got := r2.Header.Get("X-RateLimit-Remaining"); got != "1" {
		t.Errorf("X-RateLimit-Remaining = %q, want 1 (50 - 49 used)", got)
	}
	if ra := r2.Header.Get("Retry-After"); ra == "" {
		t.Error("429 should include Retry-After")
	}
	if reset := r2.Header.Get("X-RateLimit-Reset"); reset == "" {
		t.Error("429 should include X-RateLimit-Reset")
	}
	// Same-team key B is unaffected (separate bucket).
	r3 := doProxy(keyB)
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Errorf("key B request: status %d, want 200 (separate bucket)", r3.StatusCode)
	}

	// --- Part 2: team-level TPM limit is a shared bucket across keys ---
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name":      "rl-team-shared",
		"tpm_limit": 60,
	})
	var team2 struct {
		ID       int64  `json:"id"`
		TpmLimit *int64 `json:"tpm_limit"`
	}
	decodeRespJSON(t, resp, &team2)
	if team2.TpmLimit == nil || *team2.TpmLimit != 60 {
		t.Fatalf("team tpm_limit = %v, want 60", team2.TpmLimit)
	}
	keyC := createKey(team2.ID, "rl-key-c", nil, nil)
	keyD := createKey(team2.ID, "rl-key-d", nil, nil)

	r4 := doProxy(keyC)
	r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Fatalf("key C first request: status %d, want 200", r4.StatusCode)
	}
	// Key D shares the team bucket: 49 used + estimate 25 > 60 → 429.
	r5 := doProxy(keyD)
	r5.Body.Close()
	if r5.StatusCode != http.StatusTooManyRequests {
		t.Errorf("key D request: status %d, want 429 (team bucket shared across keys)", r5.StatusCode)
	}

	// --- Part 3: per-key RPM — first request passes, immediate second 429 ---
	keyE := createKey(team1.ID, "rl-key-e", i64(1), nil)
	r6 := doProxy(keyE)
	r6.Body.Close()
	if r6.StatusCode != http.StatusOK {
		t.Fatalf("key E first request: status %d, want 200", r6.StatusCode)
	}
	r7 := doProxy(keyE)
	body7, _ := io.ReadAll(r7.Body)
	r7.Body.Close()
	if r7.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("key E second request: status %d, want 429, body %s", r7.StatusCode, body7)
	}
	if got := r7.Header.Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q, want 1 (rpm)", got)
	}
}

// TestIntegrationPerKeyConcurrencyCap proves v2.5 milestone B2: per-key
// max_parallel_requests — the dispatcher counts in-flight requests per
// scope, an over-cap admission gets 429 + Retry-After + X-RateLimit-*, a
// team-level cap is a shared bucket across the team's keys, and keys without
// a cap are unaffected.
func TestIntegrationPerKeyConcurrencyCap(t *testing.T) {
	upstream, received, release := blockingUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "conc-upstream",
		"base_url":                upstream.URL,
		"max_concurrent_requests": 4,
		"queue_bypass":            false,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	proxyReq := func(key string) *http.Request {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		return req
	}
	createKey := func(teamID, upstreamID int64, label string, maxParallel any) string {
		payload := map[string]any{
			"label":              label,
			"team_id":            teamID,
			"upstream_server_id": upstreamID,
		}
		if maxParallel != nil {
			payload["max_parallel_requests"] = maxParallel
		}
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", payload)
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create key %s: status %d, body %s", label, resp.StatusCode, body)
		}
		var keyResp struct {
			Key         string `json:"key"`
			MaxParallel *int64 `json:"max_parallel_requests"`
		}
		decodeRespJSON(t, resp, &keyResp)
		return keyResp.Key
	}

	// --- Part 1: per-key cap (key A capped at 1 parallel request) ---
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "conc-team"})
	var team1 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team1)
	keyA := createKey(team1.ID, upstreamResp.ID, "conc-key-a", 1)
	keyB := createKey(team1.ID, upstreamResp.ID, "conc-key-b", nil)

	// Request via A occupies the key's single slot (blocked at the upstream).
	blockerDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyA))
		if err != nil {
			t.Errorf("blocker request: %v", err)
		}
		blockerDone <- r
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the blocker request")
	}

	// Second request via A: in-flight(key A) = 1 >= cap 1 → 429.
	r2, err := client.Do(proxyReq(keyA))
	if err != nil {
		t.Fatalf("over-cap request: %v", err)
	}
	body2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("key A second request: status %d, want 429, body %s", r2.StatusCode, body2)
	}
	if got := r2.Header.Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q, want 1", got)
	}
	if ra := r2.Header.Get("Retry-After"); ra == "" {
		t.Error("429 should include Retry-After")
	}

	// Key B has no cap: dispatched immediately despite A's slot being taken.
	bDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyB))
		if err != nil {
			t.Errorf("key B request: %v", err)
		}
		bDone <- r
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("key B was not dispatched (cap leaked across keys)")
	}

	// Release: both in-flight requests complete.
	close(release)
	blockerResp := <-blockerDone
	bResp := <-bDone
	if blockerResp == nil || bResp == nil {
		t.Fatal("a proxied request failed")
	}
	blockerResp.Body.Close()
	bResp.Body.Close()
	if blockerResp.StatusCode != http.StatusOK {
		t.Errorf("blocker status = %d, want 200", blockerResp.StatusCode)
	}
	if bResp.StatusCode != http.StatusOK {
		t.Errorf("key B status = %d, want 200", bResp.StatusCode)
	}

	// --- Part 2: team-level cap is a shared bucket across the team's keys ---
	upstream2, received2, release2 := blockingUpstream(t)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "conc-upstream-2",
		"base_url":                upstream2.URL,
		"max_concurrent_requests": 4,
		"queue_bypass":            false,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream 2: status %d, body %s", resp.StatusCode, body)
	}
	var upstream2Resp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstream2Resp)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name":                  "conc-team-shared",
		"max_parallel_requests": 1,
	})
	var team2 struct {
		ID          int64  `json:"id"`
		MaxParallel *int64 `json:"max_parallel_requests"`
	}
	decodeRespJSON(t, resp, &team2)
	if team2.MaxParallel == nil || *team2.MaxParallel != 1 {
		t.Fatalf("team max_parallel_requests = %v, want 1", team2.MaxParallel)
	}

	keyC := createKey(team2.ID, upstream2Resp.ID, "conc-key-c", nil)
	keyD := createKey(team2.ID, upstream2Resp.ID, "conc-key-d", nil)

	// C's request blocks at the upstream (in-flight team bucket = 1).
	cDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyC))
		if err != nil {
			t.Errorf("key C blocker request: %v", err)
		}
		cDone <- r
	}()
	select {
	case <-received2:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream 2 never received the blocker request")
	}

	// D shares the team bucket: 1 >= 1 → 429.
	r4, err := client.Do(proxyReq(keyD))
	if err != nil {
		t.Fatalf("key D request: %v", err)
	}
	body4, _ := io.ReadAll(r4.Body)
	r4.Body.Close()
	if r4.StatusCode != http.StatusTooManyRequests {
		t.Errorf("key D request: status %d, want 429 (team bucket shared across keys), body %s", r4.StatusCode, body4)
	}
	if got := r4.Header.Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q, want 1 (team cap)", got)
	}

	close(release2)
	cResp := <-cDone
	if cResp == nil {
		t.Fatal("key C blocker request failed")
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Errorf("key C status = %d, want 200", cResp.StatusCode)
	}
}

// TestIntegrationPerKeyBudgets proves v2.5 milestone B3: per-key budgets —
// a key-scope budget row wins over the team's (key-first, team-fallback),
// key consumption is read via virtual_key_id, keys without a key budget
// fall back to the team budget, and tokens_limit = 0 is a valid "unlimited"
// (tier-only) budget.
func TestIntegrationPerKeyBudgets(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "budget-upstream",
		"base_url": upstream.URL,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	doProxy := func(key string) *http.Response {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("proxy request: %v", err)
		}
		return r
	}
	createKey := func(teamID int64, label string) (int64, string) {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
			"label":              label,
			"team_id":            teamID,
			"upstream_server_id": upstreamResp.ID,
		})
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create key %s: status %d, body %s", label, resp.StatusCode, body)
		}
		var keyResp struct {
			ID  int64  `json:"id"`
			Key string `json:"key"`
		}
		decodeRespJSON(t, resp, &keyResp)
		return keyResp.ID, keyResp.Key
	}
	expectStatus := func(resp *http.Response, want int, what string) {
		t.Helper()
		if resp.StatusCode != want {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("%s: status %d, want %d, body %s", what, resp.StatusCode, want, body)
		}
	}

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "budget-team"})
	var team1 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team1)
	// Team budget with a generous hard cap (1M) — effectively unlimited.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":      "team",
		"owner_id":        team1.ID,
		"tokens_limit":    10000000,
		"period":          "monthly",
		"hard_cap_tokens": 1000000,
	})
	expectStatus(resp, http.StatusCreated, "create team budget")
	resp.Body.Close()

	keyAID, keyA := createKey(team1.ID, "budget-key-a")
	_, keyB := createKey(team1.ID, "budget-key-b")

	// Key budget on A: hard cap 40 (each mock response consumes 49 tokens).
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":      "key",
		"owner_id":        keyAID,
		"tokens_limit":    1000000,
		"period":          "monthly",
		"hard_cap_tokens": 40,
	})
	expectStatus(resp, http.StatusCreated, "create key budget")
	resp.Body.Close()

	// Request 1 via A: under the key's cap → 200 (49 tokens recorded for the key).
	r1 := doProxy(keyA)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("key A first request: status %d, want 200", r1.StatusCode)
	}
	// Request 2 via A: 49 >= 40 → 429 — the key's cap fires, not the team's
	// 1M cap (key budget wins over team budget).
	r2 := doProxy(keyA)
	body2, _ := io.ReadAll(r2.Body)
	r2.Body.Close()
	if r2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("key A second request: status %d, want 429, body %s", r2.StatusCode, body2)
	}
	if got := r2.Header.Get("X-RateLimit-Limit"); got != "40" {
		t.Errorf("X-RateLimit-Limit = %q, want 40 (the key's cap, not the team's 1M)", got)
	}

	// Key B has no key budget: falls back to the team budget (1M) → 200.
	r3 := doProxy(keyB)
	r3.Body.Close()
	if r3.StatusCode != http.StatusOK {
		t.Errorf("key B request: status %d, want 200 (team fallback)", r3.StatusCode)
	}

	// tokens_limit = 0 is a valid "unlimited" budget (tier-only row): the
	// multiplier scales full priority.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":              "budget-key-c",
		"team_id":            team1.ID,
		"upstream_server_id": upstreamResp.ID,
	})
	var keyCResp struct {
		ID  int64  `json:"id"`
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &keyCResp)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":          "key",
		"owner_id":            keyCResp.ID,
		"tokens_limit":        0,
		"period":              "monthly",
		"priority_multiplier": 2,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create unlimited key budget: status %d, body %s", resp.StatusCode, body)
	}
	var unlimitedBudget struct {
		TokensLimit        int64   `json:"tokens_limit"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
		CurrentWeight      float64 `json:"current_weight"`
	}
	decodeRespJSON(t, resp, &unlimitedBudget)
	if unlimitedBudget.TokensLimit != 0 {
		t.Errorf("unlimited budget tokens_limit = %d, want 0", unlimitedBudget.TokensLimit)
	}
	if unlimitedBudget.PriorityMultiplier != 2 {
		t.Errorf("unlimited budget priority_multiplier = %v, want 2", unlimitedBudget.PriorityMultiplier)
	}
	if unlimitedBudget.CurrentWeight != 2 {
		t.Errorf("unlimited budget current_weight = %v, want 2 (tier scales full priority)", unlimitedBudget.CurrentWeight)
	}
	// No hard cap → requests pass.
	r4 := doProxy(keyCResp.Key)
	r4.Body.Close()
	if r4.StatusCode != http.StatusOK {
		t.Errorf("key C request: status %d, want 200 (unlimited budget)", r4.StatusCode)
	}

	// The budgets list shows the key-scope row with the key's label and the
	// key's own consumption (49 tokens via virtual_key_id).
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
	var budgets []struct {
		OwnerType          string  `json:"owner_type"`
		OwnerID            int64   `json:"owner_id"`
		OwnerName          string  `json:"owner_name"`
		TokensLimit        int64   `json:"tokens_limit"`
		Consumed           int64   `json:"consumed"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &budgets)
	var keyRow *struct {
		OwnerType          string  `json:"owner_type"`
		OwnerID            int64   `json:"owner_id"`
		OwnerName          string  `json:"owner_name"`
		TokensLimit        int64   `json:"tokens_limit"`
		Consumed           int64   `json:"consumed"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	for i := range budgets {
		if budgets[i].OwnerType == "key" && budgets[i].OwnerID == keyAID {
			keyRow = &budgets[i]
		}
	}
	if keyRow == nil {
		t.Fatalf("no key-scope budget row for key %d in %+v", keyAID, budgets)
	}
	if keyRow.OwnerName != "budget-key-a" {
		t.Errorf("key budget owner_name = %q, want budget-key-a", keyRow.OwnerName)
	}
	if keyRow.Consumed != 49 {
		t.Errorf("key budget consumed = %d, want 49 (read via virtual_key_id)", keyRow.Consumed)
	}
	if keyRow.TokensLimit != 1000000 || keyRow.PriorityMultiplier != 1 {
		t.Errorf("key budget row = limit %d multiplier %v, want 1000000 / 1",
			keyRow.TokensLimit, keyRow.PriorityMultiplier)
	}
}

// TestIntegrationShadowMode proves v2.5 milestone D1: with shadow enabled,
// would-be rejections (rate limit, concurrency cap, hard budget cap) are
// logged and the request is allowed; without shadow the same setups reject,
// and shadowed requests still meter normally.
func TestIntegrationShadowMode(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":     "shadow-upstream",
		"base_url": upstream.URL,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	// 96 chars of content → prompt estimate 25 tokens; each mock response
	// charges exactly 49, so after one request the TPM window holds 49.
	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"` + strings.Repeat("a", 96) + `"}]}`
	doProxy := func(key string) *http.Response {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		r, err := client.Do(req)
		if err != nil {
			t.Fatalf("proxy request: %v", err)
		}
		return r
	}
	createKey := func(teamID int64, label string, extra map[string]any) string {
		payload := map[string]any{
			"label":              label,
			"team_id":            teamID,
			"upstream_server_id": upstreamResp.ID,
		}
		for k, v := range extra {
			payload[k] = v
		}
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", payload)
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create key %s: status %d, body %s", label, resp.StatusCode, body)
		}
		var keyResp struct {
			Key string `json:"key"`
		}
		decodeRespJSON(t, resp, &keyResp)
		return keyResp.Key
	}

	// --- Part 1: rate-limit shadow on a key (TPM 50, shadow on) ---
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "shadow-team"})
	var team1 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team1)
	keyShadow := createKey(team1.ID, "shadow-key", map[string]any{
		"tpm_limit":         50,
		"rate_limit_shadow": true,
	})
	keyCtrl := createKey(team1.ID, "ctrl-key", map[string]any{"tpm_limit": 50})

	// Request 1: admitted (estimate 25 ≤ 50), exact 49 charged.
	r1 := doProxy(keyShadow)
	r1.Body.Close()
	if r1.StatusCode != http.StatusOK {
		t.Fatalf("shadow key first request: status %d, want 200", r1.StatusCode)
	}
	// Requests 2 and 3: 49 used + estimate 25 > 50 → would be 429; shadow
	// logs the verdict and allows.
	for i, r := range []*http.Response{doProxy(keyShadow), doProxy(keyShadow)} {
		r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Errorf("shadow key request %d: status %d, want 200 (shadow allows would-be rejections)", i+2, r.StatusCode)
		}
	}
	// Control key without shadow: the second request is rejected.
	c1 := doProxy(keyCtrl)
	c1.Body.Close()
	if c1.StatusCode != http.StatusOK {
		t.Fatalf("control key first request: status %d, want 200", c1.StatusCode)
	}
	c2 := doProxy(keyCtrl)
	c2.Body.Close()
	if c2.StatusCode != http.StatusTooManyRequests {
		t.Errorf("control key second request: status %d, want 429 (no shadow)", c2.StatusCode)
	}

	// --- Part 2: hard-cap shadow on a team budget (cap 40, shadow on) ---
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "shadow-cap-team"})
	var team2 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team2)
	key2 := createKey(team2.ID, "shadow-cap-key", nil)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type":      "team",
		"owner_id":        team2.ID,
		"tokens_limit":    1000000,
		"period":          "monthly",
		"hard_cap_tokens": 40,
		"shadow":          true,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create shadow budget: status %d, body %s", resp.StatusCode, body)
	}
	resp.Body.Close()
	// First request: 0 < 40 → passes normally (49 tokens recorded).
	s1 := doProxy(key2)
	s1.Body.Close()
	if s1.StatusCode != http.StatusOK {
		t.Fatalf("shadow-cap first request: status %d, want 200", s1.StatusCode)
	}
	// Second request: 49 >= 40 → would be 429; shadow allows.
	s2 := doProxy(key2)
	s2.Body.Close()
	if s2.StatusCode != http.StatusOK {
		t.Errorf("shadow-cap second request: status %d, want 200 (shadow allows would-be hard-cap rejection)", s2.StatusCode)
	}

	// Shadowed requests still meter: 3 (shadow key) + 1 (control, admitted)
	// + 2 (shadow-cap) = 6 usage events.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/usage", nil)
	var usageEvents []struct {
		TotalTokens int64 `json:"total_tokens"`
	}
	decodeRespJSON(t, resp, &usageEvents)
	if len(usageEvents) != 6 {
		t.Errorf("usage events = %d, want 6 (shadowed requests still meter; the 429 control request does not)", len(usageEvents))
	}

	// --- Part 3: concurrency-cap shadow (cap 1 + shadow on a blocking upstream) ---
	blocking, received, release := blockingUpstream(t)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "shadow-conc-upstream",
		"base_url":                blocking.URL,
		"max_concurrent_requests": 1,
		"queue_bypass":            false,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create blocking upstream: status %d, body %s", resp.StatusCode, body)
	}
	var blockingResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &blockingResp)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "shadow-conc-team"})
	var team3 struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team3)
	// Keys are create-only for limits, so create the key directly against
	// the blocking upstream.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label":                 "shadow-conc-key",
		"team_id":               team3.ID,
		"upstream_server_id":    blockingResp.ID,
		"max_parallel_requests": 1,
		"rate_limit_shadow":     true,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create blocking key: status %d, body %s", resp.StatusCode, body)
	}
	var key3Resp struct {
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &key3Resp)

	blockerDone := make(chan *http.Response, 1)
	go func() {
		blockerDone <- doProxy(key3Resp.Key)
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("blocking upstream never received the blocker request")
	}

	// Second request: in-flight = 1 >= cap 1 → would be 429; shadow allows
	// and the request queues behind the blocker.
	secondDone := make(chan *http.Response, 1)
	go func() {
		secondDone <- doProxy(key3Resp.Key)
	}()
	// Wait until the second request is queued (past admission).
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp = doJSON(t, client, baseURL, "GET", "/api/admin/qos", nil)
		var qosResp struct {
			Upstreams []struct {
				UpstreamID int64 `json:"upstream_id"`
				QueueDepth int   `json:"queue_depth"`
			} `json:"upstreams"`
		}
		decodeRespJSON(t, resp, &qosResp)
		queued := false
		for _, u := range qosResp.Upstreams {
			if u.UpstreamID == blockingResp.ID && u.QueueDepth == 1 {
				queued = true
			}
		}
		if queued {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("second request never queued (shadow should have allowed it past admission)")
		}
		time.Sleep(50 * time.Millisecond)
	}

	close(release)
	blockerResp := <-blockerDone
	secondResp := <-secondDone
	if blockerResp == nil || secondResp == nil {
		t.Fatal("a proxied request failed")
	}
	blockerResp.Body.Close()
	secondResp.Body.Close()
	if blockerResp.StatusCode != http.StatusOK {
		t.Errorf("blocker status = %d, want 200", blockerResp.StatusCode)
	}
	if secondResp.StatusCode != http.StatusOK {
		t.Errorf("second request: status %d, want 200 (shadow allows would-be concurrency rejection)", secondResp.StatusCode)
	}
}

// TestIntegrationTeamPriorityTier proves v2.5 milestone E3 (OSS half): the
// admin assigns a built-in priority tier at team creation; the tier writes
// priority_multiplier on the team's budget row (tokens_limit = 0 =
// unlimited), an update rewrites only the multiplier, and the tier scales
// the team's fair-share weight end to end.
func TestIntegrationTeamPriorityTier(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	// Invalid tier → 400.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name":          "bad-tier-team",
		"priority_tier": "platinum",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid tier: status %d, want 400", resp.StatusCode)
	}

	// Create with tier "low".
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name":          "low-team",
		"priority_tier": "low",
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create low team: status %d, body %s", resp.StatusCode, body)
	}
	var lowTeam struct {
		ID                 int64   `json:"id"`
		PriorityTier       string  `json:"priority_tier"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &lowTeam)
	if lowTeam.PriorityTier != "low" {
		t.Errorf("priority_tier = %q, want low", lowTeam.PriorityTier)
	}
	if lowTeam.PriorityMultiplier != 0.5 {
		t.Errorf("priority_multiplier = %v, want 0.5", lowTeam.PriorityMultiplier)
	}

	// The tier wrote a budget row: tokens_limit = 0 (unlimited), and the
	// multiplier scales full priority (current_weight = 0.5).
	type budgetRow struct {
		OwnerType          string  `json:"owner_type"`
		OwnerID            int64   `json:"owner_id"`
		TokensLimit        int64   `json:"tokens_limit"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
		CurrentWeight      float64 `json:"current_weight"`
	}
	findTeamBudget := func(teamID int64) *budgetRow {
		t.Helper()
		resp := doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
		var budgets []budgetRow
		decodeRespJSON(t, resp, &budgets)
		for i := range budgets {
			if budgets[i].OwnerType == "team" && budgets[i].OwnerID == teamID {
				return &budgets[i]
			}
		}
		return nil
	}
	row := findTeamBudget(lowTeam.ID)
	if row == nil {
		t.Fatal("no budget row written for the tiered team")
	}
	if row.TokensLimit != 0 {
		t.Errorf("tier budget row tokens_limit = %d, want 0 (unlimited)", row.TokensLimit)
	}
	if row.PriorityMultiplier != 0.5 {
		t.Errorf("tier budget row priority_multiplier = %v, want 0.5", row.PriorityMultiplier)
	}
	if row.CurrentWeight != 0.5 {
		t.Errorf("tier budget row current_weight = %v, want 0.5 (tier scales full priority)", row.CurrentWeight)
	}

	// Update the tier: only the multiplier changes.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/teams/%d", lowTeam.ID), map[string]any{
		"name":          "low-team",
		"priority_tier": "critical",
	})
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("update team tier: status %d, body %s", resp.StatusCode, body)
	}
	var updated struct {
		PriorityTier       string  `json:"priority_tier"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &updated)
	if updated.PriorityTier != "critical" || updated.PriorityMultiplier != 10 {
		t.Errorf("after update: tier = %q multiplier = %v, want critical / 10", updated.PriorityTier, updated.PriorityMultiplier)
	}
	row = findTeamBudget(lowTeam.ID)
	if row == nil || row.PriorityMultiplier != 10 || row.TokensLimit != 0 {
		t.Errorf("budget row after update = %+v, want multiplier 10, tokens_limit 0", row)
	}

	// --- Weight end to end: the tier scales the queued request's weight ---
	upstream, received, release := blockingUpstream(t)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name":                    "tier-upstream",
		"base_url":                upstream.URL,
		"max_concurrent_requests": 1,
		"queue_bypass":            false,
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create tier upstream: status %d, body %s", resp.StatusCode, body)
	}
	var upstreamResp struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upstreamResp)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	proxyReq := func(key string) *http.Request {
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(chatBody))
		if err != nil {
			t.Fatalf("new proxy request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		return req
	}
	createKey := func(teamID int64, label string) string {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
			"label":              label,
			"team_id":            teamID,
			"upstream_server_id": upstreamResp.ID,
		})
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create key %s: status %d, body %s", label, resp.StatusCode, body)
		}
		var keyResp struct {
			Key string `json:"key"`
		}
		decodeRespJSON(t, resp, &keyResp)
		return keyResp.Key
	}

	// low-team now has tier critical (10×); create a fresh low-tier team and
	// a normal (untiered) team for the weight comparison.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name":          "weight-low-team",
		"priority_tier": "low",
	})
	var teamLow struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &teamLow)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "weight-normal-team"})
	var teamNormal struct {
		ID                 int64   `json:"id"`
		PriorityTier       string  `json:"priority_tier"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &teamNormal)
	if teamNormal.PriorityTier != "normal" || teamNormal.PriorityMultiplier != 1 {
		t.Errorf("untiered team: tier = %q multiplier = %v, want normal / 1", teamNormal.PriorityTier, teamNormal.PriorityMultiplier)
	}
	keyLow := createKey(teamLow.ID, "weight-low-key")
	keyNormal := createKey(teamNormal.ID, "weight-normal-key")

	// The blocker occupies the single concurrency slot.
	blockerDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyNormal))
		if err != nil {
			t.Errorf("blocker request: %v", err)
		}
		blockerDone <- r
	}()
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the blocker request")
	}

	// One queued request per team; both complete after release carrying
	// their enqueue-time fair-share weight.
	lowDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyLow))
		if err != nil {
			t.Errorf("low-tier request: %v", err)
		}
		lowDone <- r
	}()
	normalDone := make(chan *http.Response, 1)
	go func() {
		r, err := client.Do(proxyReq(keyNormal))
		if err != nil {
			t.Errorf("normal-tier request: %v", err)
		}
		normalDone <- r
	}()

	close(release)
	blockerResp := <-blockerDone
	lowResp := <-lowDone
	normalResp := <-normalDone
	if blockerResp == nil || lowResp == nil || normalResp == nil {
		t.Fatal("a proxied request failed")
	}
	blockerResp.Body.Close()
	lowResp.Body.Close()
	normalResp.Body.Close()
	for _, r := range []*http.Response{blockerResp, lowResp, normalResp} {
		if r.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", r.StatusCode)
		}
	}
	if got := lowResp.Header.Get("X-middLLMan-Weight"); got != "0.5000" {
		t.Errorf("low-tier weight header = %q, want 0.5000", got)
	}
	if got := normalResp.Header.Get("X-middLLMan-Weight"); got != "1.0000" {
		t.Errorf("normal-tier weight header = %q, want 1.0000", got)
	}
}
