package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/db"
)

// judgeUpstream returns a mock upstream whose chat completion content is the
// given string — used as the judge model in NL policy compilation tests.
func judgeUpstream(t *testing.T, content string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		contentJSON, err := json.Marshal(content)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"chatcmpl-judge","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%s},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":20,"total_tokens":30}}`, contentJSON)
	}))
	t.Cleanup(up.Close)
	return up
}

// createUpstream is a small helper returning the new upstream's ID.
func createUpstream(t *testing.T, client *http.Client, baseURL, name, upstreamURL string) int64 {
	t.Helper()
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": name, "base_url": upstreamURL,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create upstream %s: status %d, body %s", name, resp.StatusCode, body)
	}
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)
	return up.ID
}

// TestIntegrationNLPolicyGated verifies the NL-policy and behavioral-spec
// endpoints are gated behind the enterprise `nl_policies` feature (402 in
// OSS) and that writes additionally require the operator role (403 for
// viewers when licensed).
func TestIntegrationNLPolicyGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/admin/policies/compile", map[string]any{"text": "block everything"}},
		{"GET", "/api/admin/behavioral-specs", nil},
		{"POST", "/api/admin/behavioral-specs", map[string]any{"scope_type": "team", "scope_id": 1}},
		{"PATCH", "/api/admin/behavioral-specs/1", map[string]any{"max_tokens_per_request": 10}},
	} {
		resp := doJSON(t, client, baseURL, tc.method, tc.path, tc.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("%s %s without license: status %d, want 402", tc.method, tc.path, resp.StatusCode)
		}
	}

	// Licensed, but a viewer may not write (operator role required); reads
	// are allowed for any admin role.
	_, lclient, lbase := setupLicensedIntegrationTest(t)
	resp := doJSON(t, lclient, lbase, "POST", "/api/admin/admins", map[string]any{
		"username": "nl-viewer", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer: status %d", resp.StatusCode)
	}
	viewer := loginAs(t, lbase, "nl-viewer", "viewerpass1")
	resp = doJSON(t, viewer, lbase, "GET", "/api/admin/behavioral-specs", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("viewer GET specs: status %d, want 200", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/policies/compile", map[string]any{"text": "x"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST compile: status %d, want 403", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "team", "scope_id": 1,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST spec: status %d, want 403", resp.StatusCode)
	}
}

// TestIntegrationNLPolicyCompile exercises the judge-model compilation:
// preview, save (policy persisted), refusal to save invalid rules, and the
// request validation errors.
func TestIntegrationNLPolicyCompile(t *testing.T) {
	validRules := `[{"type":"keyword","pattern":"forbidden-topic","target":"request","action":"block"},{"type":"pii","kind":"email","action":"mask"}]`
	mixedRules := `[{"type":"keyword","pattern":"ok-rule","action":"block"},{"type":"keyword","action":"block"}]`
	judge := judgeUpstream(t, validRules)
	judgeMixed := judgeUpstream(t, mixedRules)
	judgeGarbage := judgeUpstream(t, "I cannot compile that, sorry.")

	_, client, baseURL := setupLicensedIntegrationTest(t)
	judgeID := createUpstream(t, client, baseURL, "judge", judge.URL)
	judgeMixedID := createUpstream(t, client, baseURL, "judge-mixed", judgeMixed.URL)
	judgeGarbageID := createUpstream(t, client, baseURL, "judge-garbage", judgeGarbage.URL)

	// Request validation.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"empty text", map[string]any{"scope_type": "global", "judge_upstream_id": judgeID}},
		{"bad scope", map[string]any{"text": "block stuff", "scope_type": "bogus", "judge_upstream_id": judgeID}},
		{"missing judge", map[string]any{"text": "block stuff", "scope_type": "global"}},
		{"unknown scope id", map[string]any{"text": "block stuff", "scope_type": "team", "scope_id": 999999, "judge_upstream_id": judgeID}},
		{"missing upstream", map[string]any{"text": "block stuff", "scope_type": "global", "judge_upstream_id": 999999}},
	} {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", tc.body)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, resp.StatusCode, body)
		}
	}

	// Preview: 200, two valid rules, no policy persisted.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text":       "block the forbidden topic and mask email addresses",
		"scope_type": "global", "judge_upstream_id": judgeID,
	})
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("preview: status %d, body %s", resp.StatusCode, body)
	}
	var preview nlCompileResponse
	decodeRespJSON(t, resp, &preview)
	if len(preview.Rules) != 2 || len(preview.Invalid) != 0 || preview.PolicyID != 0 {
		t.Fatalf("preview: unexpected response %+v", preview)
	}

	// Save: 201 with a policy id; the policy + rules are persisted.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text":       "block the forbidden topic and mask email addresses",
		"scope_type": "global", "judge_upstream_id": judgeID,
		"name": "nl-test", "save": true,
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("save: status %d, body %s", resp.StatusCode, body)
	}
	var saved nlCompileResponse
	decodeRespJSON(t, resp, &saved)
	if saved.PolicyID == 0 {
		t.Fatalf("save: no policy id in %+v", saved)
	}
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/guardrails/policies/%d/rules", saved.PolicyID), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list compiled rules: status %d", resp.StatusCode)
	}
	var rules []map[string]any
	decodeRespJSON(t, resp, &rules)
	if len(rules) != 2 {
		t.Fatalf("compiled policy has %d rules, want 2", len(rules))
	}

	// Saving a duplicate name in the same scope conflicts.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text": "again", "scope_type": "global", "judge_upstream_id": judgeID,
		"name": "nl-test", "save": true,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate save: status %d, want 409", resp.StatusCode)
	}

	// A judge response with one valid + one invalid rule: preview is 200
	// (invalid listed), save is refused with 400.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text": "block stuff", "scope_type": "global", "judge_upstream_id": judgeMixedID,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mixed preview: status %d", resp.StatusCode)
	}
	var mixed nlCompileResponse
	decodeRespJSON(t, resp, &mixed)
	if len(mixed.Rules) != 1 || len(mixed.Invalid) != 1 {
		t.Fatalf("mixed preview: got %d rules / %d invalid", len(mixed.Rules), len(mixed.Invalid))
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text": "block stuff", "scope_type": "global", "judge_upstream_id": judgeMixedID,
		"name": "nl-mixed", "save": true,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("mixed save: status %d, want 400", resp.StatusCode)
	}

	// A judge response with no JSON array is a 422.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/policies/compile", map[string]any{
		"text": "block stuff", "scope_type": "global", "judge_upstream_id": judgeGarbageID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Errorf("garbage judge: status %d, want 422", resp.StatusCode)
	}
}

// TestIntegrationBehavioralSpecsCRUD covers spec validation, upsert, list,
// and partial update.
func TestIntegrationBehavioralSpecsCRUD(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)
	_, teamID, keyID, _ := createGuardrailTestFixture(t, client, baseURL, mock.URL)

	// Validation errors.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"bad scope type", map[string]any{"scope_type": "org", "scope_id": 1}},
		{"unknown team", map[string]any{"scope_type": "team", "scope_id": 999999}},
		{"unknown key", map[string]any{"scope_type": "key", "scope_id": 999999}},
		{"zero max tokens", map[string]any{"scope_type": "team", "scope_id": teamID, "max_tokens_per_request": 0}},
		{"negative max tokens", map[string]any{"scope_type": "team", "scope_id": teamID, "max_tokens_per_request": -5}},
		{"hour out of range", map[string]any{"scope_type": "team", "scope_id": teamID, "allowed_from_hour": 24}},
		{"same from/to", map[string]any{"scope_type": "team", "scope_id": teamID, "allowed_from_hour": 9, "allowed_to_hour": 9}},
	} {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", tc.body)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, resp.StatusCode, body)
		}
	}

	// Upsert a team spec.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "team", "scope_id": teamID, "max_tokens_per_request": 100,
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("upsert team spec: status %d, body %s", resp.StatusCode, body)
	}
	var teamSpec behavioralSpec
	decodeRespJSON(t, resp, &teamSpec)
	if teamSpec.ID == 0 || teamSpec.ScopeName != "gr-team" {
		t.Fatalf("upsert team spec: unexpected %+v", teamSpec)
	}
	if teamSpec.MaxTokensPerRequest == nil || *teamSpec.MaxTokensPerRequest != 100 {
		t.Fatalf("upsert team spec: max_tokens = %v, want 100", teamSpec.MaxTokensPerRequest)
	}

	// Upserting the same scope replaces (same id).
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "team", "scope_id": teamID, "max_tokens_per_request": 200,
	})
	var teamSpec2 behavioralSpec
	decodeRespJSON(t, resp, &teamSpec2)
	if resp.StatusCode != http.StatusCreated || teamSpec2.ID != teamSpec.ID {
		t.Fatalf("re-upsert: status %d, id %d (want same id %d)", resp.StatusCode, teamSpec2.ID, teamSpec.ID)
	}
	if teamSpec2.MaxTokensPerRequest == nil || *teamSpec2.MaxTokensPerRequest != 200 {
		t.Fatalf("re-upsert: max_tokens = %v, want 200", teamSpec2.MaxTokensPerRequest)
	}

	// A key-scope spec.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "key", "scope_id": keyID, "allowed_from_hour": 9, "allowed_to_hour": 17,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upsert key spec: status %d", resp.StatusCode)
	}
	var keySpec behavioralSpec
	decodeRespJSON(t, resp, &keySpec)
	if keySpec.ScopeName != "gr-key" {
		t.Fatalf("key spec scope name = %q, want gr-key", keySpec.ScopeName)
	}

	// List resolves scope names for both scopes.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/behavioral-specs", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list specs: status %d", resp.StatusCode)
	}
	var specs []behavioralSpec
	decodeRespJSON(t, resp, &specs)
	if len(specs) != 2 {
		t.Fatalf("list specs: got %d, want 2", len(specs))
	}

	// Partial update: only max_tokens changes; hours stay nil.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/behavioral-specs/%d", teamSpec.ID), map[string]any{
		"max_tokens_per_request": 300,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch spec: status %d", resp.StatusCode)
	}
	var patched behavioralSpec
	decodeRespJSON(t, resp, &patched)
	if patched.MaxTokensPerRequest == nil || *patched.MaxTokensPerRequest != 300 || patched.AllowedFromHour != nil {
		t.Fatalf("patch spec: unexpected %+v", patched)
	}

	// Partial update with an invalid combination is rejected.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/behavioral-specs/%d", teamSpec.ID), map[string]any{
		"allowed_from_hour": 5, "allowed_to_hour": 5,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("patch same hours: status %d, want 400", resp.StatusCode)
	}

	// Moving a spec onto a scope that already has one conflicts.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/behavioral-specs/%d", teamSpec.ID), map[string]any{
		"scope_type": "key", "scope_id": keyID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("patch onto occupied scope: status %d, want 409", resp.StatusCode)
	}

	// Unknown id is a 404.
	resp = doJSON(t, client, baseURL, "PATCH", "/api/admin/behavioral-specs/999999", map[string]any{
		"max_tokens_per_request": 1,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("patch unknown id: status %d, want 404", resp.StatusCode)
	}
}

// TestIntegrationBehavioralSpecEnforcement verifies the proxy enforcement:
// max_tokens over the limit → 413 (audited), within the limit → 200, a key
// spec wins over its team's spec, and the allowed-hours window → 403/200.
func TestIntegrationBehavioralSpecEnforcement(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)
	upID, teamID, keyID, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)

	chatBody := func(maxTokens int) string {
		return fmt.Sprintf(`{"model":"test-model","max_tokens":%d,"messages":[{"role":"user","content":"hi"}]}`, maxTokens)
	}

	// Team spec: max 100 tokens per request.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "team", "scope_id": teamID, "max_tokens_per_request": 100,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upsert team spec: status %d", resp.StatusCode)
	}

	// Over the limit → 413.
	status, _, body := proxyChat(t, client, baseURL, key, chatBody(500))
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("over limit: status %d, want 413 (body %s)", status, body)
	}
	if !strings.Contains(string(body), "max_tokens") {
		t.Fatalf("over limit: body %s lacks the reason", body)
	}
	// Within the limit → 200.
	status, _, _ = proxyChat(t, client, baseURL, key, chatBody(50))
	if status != http.StatusOK {
		t.Fatalf("within limit: status %d, want 200", status)
	}

	// A key spec wins over the team spec.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "key", "scope_id": keyID, "max_tokens_per_request": 10,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upsert key spec: status %d", resp.StatusCode)
	}
	status, _, _ = proxyChat(t, client, baseURL, key, chatBody(50))
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("key spec wins: status %d, want 413", status)
	}

	// The rejections were audited with the spec kind.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/audit", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list audit: status %d", resp.StatusCode)
	}
	var auditPage struct {
		Events []auditEvent `json:"events"`
	}
	decodeRespJSON(t, resp, &auditPage)
	found := 0
	for _, e := range auditPage.Events {
		if e.Verdict == "blocked" && containsString(e.MatchedRules, "behavioral_spec_max_tokens") {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("audit: found %d blocked behavioral_spec_max_tokens events, want 2", found)
	}

	// Allowed-hours window on a second team: a window that excludes the
	// current hour rejects with 403; the complementary window allows.
	teamB, keyB := createTeamAndKey(t, client, baseURL, "hours-team", upID)
	h := time.Now().Hour()
	blockedFrom, blockedTo := (h+2)%24, (h+4)%24
	allowedFrom, allowedTo := (h+23)%24, (h+1)%24
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "team", "scope_id": teamB,
		"allowed_from_hour": blockedFrom, "allowed_to_hour": blockedTo,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("upsert hours spec: status %d", resp.StatusCode)
	}
	var hoursSpec behavioralSpec
	decodeRespJSON(t, resp, &hoursSpec)

	status, _, body = proxyChat(t, client, baseURL, keyB, chatBody(50))
	if status != http.StatusForbidden {
		t.Fatalf("outside hours: status %d, want 403 (body %s)", status, body)
	}

	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/behavioral-specs/%d", hoursSpec.ID), map[string]any{
		"allowed_from_hour": allowedFrom, "allowed_to_hour": allowedTo,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch hours spec: status %d", resp.StatusCode)
	}
	status, _, _ = proxyChat(t, client, baseURL, keyB, chatBody(50))
	if status != http.StatusOK {
		t.Fatalf("inside hours: status %d, want 200", status)
	}
}

// TestIntegrationBehavioralSpecNotEnforcedInOSS verifies that without the
// `nl_policies` feature the spec API is 402-gated and specs are NOT enforced
// in the proxy (a spec row present in the DB is ignored).
func TestIntegrationBehavioralSpecNotEnforcedInOSS(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupIntegrationTestWithCfg(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
		License:       issueTestLicense(t, "inventory"), // no nl_policies
	})
	_, teamID, keyID, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/behavioral-specs", map[string]any{
		"scope_type": "key", "scope_id": keyID, "max_tokens_per_request": 1,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("POST spec without nl_policies: status %d, want 402", resp.StatusCode)
	}

	// Insert a spec row directly (the API is gated, the table is not).
	ctx := context.Background()
	pool, err := db.Connect(ctx, testDBURL(t))
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx,
		`INSERT INTO behavioral_specs (scope_type, scope_id, max_tokens_per_request) VALUES ('key', $1, 1)`,
		keyID); err != nil {
		t.Fatalf("insert spec: %v", err)
	}
	_ = teamID

	// The proxy must NOT enforce the spec without the license feature.
	body := `{"model":"test-model","max_tokens":500,"messages":[{"role":"user","content":"hi"}]}`
	status, _, _ := proxyChat(t, client, baseURL, key, body)
	if status != http.StatusOK {
		t.Fatalf("unlicensed spec must not be enforced: status %d, want 200", status)
	}
}
