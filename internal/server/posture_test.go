package server

import (
	"fmt"
	"io"
	"net/http"
	"testing"
)

// TestIntegrationPostureGated verifies the posture endpoints are gated behind
// the enterprise `posture` feature (402 in OSS).
func TestIntegrationPostureGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, path := range []string{
		"/api/admin/posture",
		"/api/admin/posture/coverage",
		"/api/admin/posture/gaps",
	} {
		resp := doJSON(t, client, baseURL, "GET", path, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("GET %s without license: status %d, want 402", path, resp.StatusCode)
		}
	}
}

// TestIntegrationPosture exercises the posture assessment, the OWASP LLM Top
// 10 coverage matrix, and the gap report against a two-upstream fixture.
func TestIntegrationPosture(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Upstream A: cleartext but reachable, key configured, risk assessed (10).
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "posture-a", "base_url": mock.URL, "api_key": "sk-a",
	})
	var upA struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upA)
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/upstreams/%d", upA.ID), map[string]any{
		"risk_score": 10, "risk_notes": "test upstream",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("assess upstream A: status %d", resp.StatusCode)
	}

	// Upstream B: unreachable port, no key, not risk-assessed, quarantined.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "posture-b", "base_url": "http://127.0.0.1:1",
	})
	var upB struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &upB)
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/upstreams/%d", upB.ID), map[string]any{
		"quarantined": true,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("quarantine upstream B: status %d", resp.StatusCode)
	}

	// One global enforcing policy: block secrets on request+response.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/guardrails/policies", map[string]any{
		"name": "posture-block-secrets", "scope_type": "global",
		"rules": []map[string]any{
			{"type": "secret", "kind": "aws_access_key", "action": "block"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create policy: status %d, body %s", resp.StatusCode, body)
	}
	resp.Body.Close()

	// A key with a model allowlist (LLM04 evidence).
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "posture-team"})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "posture-key", "team_id": team.ID, "upstream_server_id": upA.ID,
		"model_allowlist": []string{"test-model"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("create key: status %d", resp.StatusCode)
	}

	// ── Posture overview ─────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/posture", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("posture: status %d, body %s", resp.StatusCode, body)
	}
	var posture struct {
		Score     int `json:"score"`
		Upstreams []struct {
			ID         int64  `json:"id"`
			Name       string `json:"name"`
			RiskScore  *int   `json:"risk_score"`
			Quarantine bool   `json:"quarantined"`
			Checks     struct {
				TLS               bool `json:"tls"`
				AuthConfigured    bool `json:"auth_configured"`
				Reachable         bool `json:"reachable"`
				GuardrailEnforced bool `json:"guardrail_enforced"`
				RiskAssessed      bool `json:"risk_assessed"`
			} `json:"checks"`
			CoveringPolicies []struct {
				PolicyID       int64  `json:"policy_id"`
				PolicyName     string `json:"policy_name"`
				EnforcingRules int    `json:"enforcing_rules"`
			} `json:"covering_policies"`
			Score int `json:"score"`
		} `json:"upstreams"`
	}
	decodeRespJSON(t, resp, &posture)

	if len(posture.Upstreams) != 2 {
		t.Fatalf("upstreams = %d, want 2", len(posture.Upstreams))
	}
	byID := map[int64]int{}
	for i, u := range posture.Upstreams {
		byID[u.ID] = i
	}
	a := posture.Upstreams[byID[upA.ID]]
	// A: tls=false (http), auth=true, reachable=true, guardrails=true (global
	// block policy), risk_assessed=true → base 80, penalty 10*0.2=2 → 78.
	if a.Checks.TLS || !a.Checks.AuthConfigured || !a.Checks.Reachable || !a.Checks.GuardrailEnforced || !a.Checks.RiskAssessed {
		t.Errorf("upstream A checks = %+v, want tls=false auth/reachable/guardrails/risk=true", a.Checks)
	}
	if a.Score != 78 {
		t.Errorf("upstream A score = %d, want 78", a.Score)
	}
	if len(a.CoveringPolicies) == 0 {
		t.Error("upstream A should list covering policies (global block policy + default log-only)")
	}
	foundEnforcing := false
	for _, pc := range a.CoveringPolicies {
		if pc.PolicyName == "posture-block-secrets" && pc.EnforcingRules >= 1 {
			foundEnforcing = true
		}
	}
	if !foundEnforcing {
		t.Errorf("upstream A covering policies = %+v, want posture-block-secrets with >=1 enforcing rule", a.CoveringPolicies)
	}

	b := posture.Upstreams[byID[upB.ID]]
	// B: tls=false, auth=false, reachable=false, guardrails=true (global),
	// risk_assessed=false → base 20, penalty 0 → 20.
	if b.Checks.TLS || b.Checks.AuthConfigured || b.Checks.Reachable || !b.Checks.GuardrailEnforced || b.Checks.RiskAssessed {
		t.Errorf("upstream B checks = %+v, want only guardrail_enforced=true", b.Checks)
	}
	if b.Score != 20 {
		t.Errorf("upstream B score = %d, want 20", b.Score)
	}

	// Overall = mean(78, 20) = 49.
	if posture.Score != 49 {
		t.Errorf("overall score = %d, want 49", posture.Score)
	}

	// ── Coverage matrix ──────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/posture/coverage", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("coverage: status %d, body %s", resp.StatusCode, body)
	}
	var coverage struct {
		Framework  string `json:"framework"`
		Categories []struct {
			ID               string `json:"id"`
			NotApplicable    bool   `json:"not_applicable"`
			Enforced         bool   `json:"enforced"`
			RuleCount        int    `json:"rule_count"`
			CoveringPolicies []struct {
				PolicyID   int64  `json:"policy_id"`
				PolicyName string `json:"policy_name"`
				Rules      int    `json:"rules"`
			} `json:"covering_policies"`
			Evidence map[string]int64 `json:"evidence"`
		} `json:"categories"`
		CoverageRatio float64 `json:"coverage_ratio"`
	}
	decodeRespJSON(t, resp, &coverage)

	if coverage.Framework != "owasp_llm_top10" || len(coverage.Categories) != 10 {
		t.Fatalf("coverage = %s with %d categories, want owasp_llm_top10 x10", coverage.Framework, len(coverage.Categories))
	}
	catByID := map[string]int{}
	for i, c := range coverage.Categories {
		catByID[c.ID] = i
	}
	if !coverage.Categories[catByID["LLM08"]].NotApplicable {
		t.Error("LLM08 should be marked not_applicable")
	}
	// LLM02 enforced by the secret-block rule; covering policies include it.
	llm02 := coverage.Categories[catByID["LLM02"]]
	if !llm02.Enforced {
		t.Error("LLM02 should be enforced (secret block rule)")
	}
	found := false
	for _, pc := range llm02.CoveringPolicies {
		if pc.PolicyName == "posture-block-secrets" {
			found = true
		}
	}
	if !found {
		t.Errorf("LLM02 covering policies = %+v, want posture-block-secrets", llm02.CoveringPolicies)
	}
	// LLM05 enforced too: the secret rule targets both (request+response).
	if !coverage.Categories[catByID["LLM05"]].Enforced {
		t.Error("LLM05 should be enforced (response-target secret block rule)")
	}
	// LLM01 not enforced: only log-only injection/keyword rules exist.
	llm01 := coverage.Categories[catByID["LLM01"]]
	if llm01.Enforced {
		t.Error("LLM01 should not be enforced (only log-only rules)")
	}
	if llm01.RuleCount == 0 || len(llm01.CoveringPolicies) == 0 {
		t.Error("LLM01 should still list the log-only default policy as covering")
	}
	// LLM04 enforced via the key allowlist; LLM03 not (upstream B unassessed
	// and quarantined).
	if !coverage.Categories[catByID["LLM04"]].Enforced {
		t.Error("LLM04 should be enforced (model allowlist on key)")
	}
	if coverage.Categories[catByID["LLM03"]].Enforced {
		t.Error("LLM03 should not be enforced (upstream B unassessed + quarantined)")
	}
	// LLM10/LLM06 not enforced (no budgets, no rate limits, no specs).
	if coverage.Categories[catByID["LLM10"]].Enforced {
		t.Error("LLM10 should not be enforced (no budgets/rate limits)")
	}
	if coverage.Categories[catByID["LLM06"]].Enforced {
		t.Error("LLM06 should not be enforced (no specs/budgets)")
	}
	// Ratio: enforced = LLM02, LLM04, LLM05 → 3 of 9 applicable.
	if coverage.CoverageRatio != 3.0/9.0 {
		t.Errorf("coverage_ratio = %v, want %v", coverage.CoverageRatio, 3.0/9.0)
	}

	// ── Gap report ───────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/posture/gaps", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("gaps: status %d, body %s", resp.StatusCode, body)
	}
	var gapsResp struct {
		Score int `json:"score"`
		Gaps  []struct {
			Severity string `json:"severity"`
			Category string `json:"category"`
			Title    string `json:"title"`
		} `json:"gaps"`
	}
	decodeRespJSON(t, resp, &gapsResp)
	if gapsResp.Score != 49 {
		t.Errorf("gaps score = %d, want 49", gapsResp.Score)
	}
	have := map[string]bool{}
	for _, g := range gapsResp.Gaps {
		have[g.Severity+"|"+g.Category+"|"+g.Title] = true
	}
	wantGaps := []string{
		"high|upstream|Upstream posture-a is not TLS-protected",
		"high|upstream|Upstream posture-b is not TLS-protected",
		"medium|upstream|Upstream posture-b has no credential configured",
		"medium|upstream|Upstream posture-b is unreachable",
		"high|upstream|Upstream posture-b is quarantined",
		"low|LLM03|Upstream posture-b has no risk assessment",
		"medium|LLM01|Prompt Injection is not enforced",
		"medium|LLM10|Unbounded consumption: no budgets or rate limits",
		"low|LLM06|No behavioral specifications",
	}
	for _, want := range wantGaps {
		if !have[want] {
			t.Errorf("missing gap %q; got %+v", want, gapsResp.Gaps)
		}
	}
	// Upstream A is guardrail-enforced → no LLM01 upstream gap for it.
	if have["high|LLM01|Upstream posture-a has no enforcing guardrail policy"] {
		t.Error("upstream A should not have an LLM01 upstream gap (global block policy covers it)")
	}
}
