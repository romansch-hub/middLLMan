package server

import (
	"io"
	"net/http"
	"testing"
)

// TestIntegrationInventoryGated verifies the inventory endpoints are gated
// behind the enterprise `inventory` feature (402 in OSS).
func TestIntegrationInventoryGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, path := range []string{"/api/admin/inventory", "/api/admin/inventory/shadow"} {
		resp := doJSON(t, client, baseURL, "GET", path, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("GET %s without license: status %d, want 402", path, resp.StatusCode)
		}
	}
}

// TestIntegrationInventory exercises the inventory and shadow-usage APIs:
// per-model/per-owner usage attribution, allowlist-violation detection, and
// blocked-attempt capture.
func TestIntegrationInventory(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Upstream + team + key restricted to test-model via the key allowlist.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "inv-upstream", "base_url": upstream.URL,
	})
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "inv-team"})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "inv-key", "team_id": team.ID, "upstream_server_id": up.ID,
		"model_allowlist": []string{"test-model"},
	})
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create key: status %d, body %s", resp.StatusCode, body)
	}
	var key struct {
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &key)

	// A global guardrail policy that blocks a keyword (for blocked_attempts).
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/guardrails/policies", map[string]any{
		"name": "inv-block", "scope_type": "global",
		"rules": []map[string]any{
			{"type": "keyword", "pattern": "hunter2", "action": "block", "target": "request"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create policy: status %d, body %s", resp.StatusCode, body)
	}
	resp.Body.Close()

	// 1. Allowed request on the allowed model → 200, usage metered with model.
	status, _, _ := proxyChat(t, client, baseURL, key.Key,
		`{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`)
	if status != http.StatusOK {
		t.Fatalf("allowed proxy: status %d, want 200", status)
	}

	// 2. Request on a non-allowlisted model → 403 (allowlist violation).
	status, _, _ = proxyChat(t, client, baseURL, key.Key,
		`{"model":"other-model","messages":[{"role":"user","content":"hi"}]}`)
	if status != http.StatusForbidden {
		t.Fatalf("allowlist violation: status %d, want 403", status)
	}

	// 3. Request on the allowed model carrying the blocked keyword → 403.
	status, _, _ = proxyChat(t, client, baseURL, key.Key,
		`{"model":"test-model","messages":[{"role":"user","content":"the password is hunter2"}]}`)
	if status != http.StatusForbidden {
		t.Fatalf("guardrail block: status %d, want 403", status)
	}

	// ── Inventory overview ───────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/inventory", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("inventory: status %d, body %s", resp.StatusCode, body)
	}
	var inv struct {
		Upstreams []struct {
			ID          int64  `json:"id"`
			Name        string `json:"name"`
			KeyCount    int    `json:"key_count"`
			Requests    int64  `json:"requests"`
			TotalTokens int64  `json:"total_tokens"`
			LastSeen    string `json:"last_seen"`
		} `json:"upstreams"`
		Models []struct {
			Model         string   `json:"model"`
			UpstreamNames []string `json:"upstream_names"`
			Requests      int64    `json:"requests"`
			TotalTokens   int64    `json:"total_tokens"`
			Owners        []struct {
				OwnerType   string `json:"owner_type"`
				OwnerID     int64  `json:"owner_id"`
				OwnerName   string `json:"owner_name"`
				Requests    int64  `json:"requests"`
				TotalTokens int64  `json:"total_tokens"`
			} `json:"owners"`
			FirstSeen string `json:"first_seen"`
			LastSeen  string `json:"last_seen"`
		} `json:"models"`
		Owners []struct {
			OwnerType   string   `json:"owner_type"`
			OwnerID     int64    `json:"owner_id"`
			OwnerName   string   `json:"owner_name"`
			Models      []string `json:"models"`
			Requests    int64    `json:"requests"`
			TotalTokens int64    `json:"total_tokens"`
		} `json:"owners"`
		Totals struct {
			Upstreams   int   `json:"upstreams"`
			Teams       int   `json:"teams"`
			ActiveKeys  int   `json:"active_keys"`
			Requests    int64 `json:"requests"`
			TotalTokens int64 `json:"total_tokens"`
		} `json:"totals"`
	}
	decodeRespJSON(t, resp, &inv)

	if len(inv.Upstreams) != 1 || inv.Upstreams[0].ID != up.ID {
		t.Fatalf("upstreams = %+v, want exactly upstream %d", inv.Upstreams, up.ID)
	}
	u := inv.Upstreams[0]
	if u.KeyCount != 1 || u.Requests != 1 || u.TotalTokens != 49 || u.LastSeen == "" {
		t.Errorf("upstream aggregates = %+v, want 1 key / 1 request / 49 tokens / last_seen set", u)
	}

	// Exactly one model (the allowed one): blocked requests meter nothing.
	if len(inv.Models) != 1 || inv.Models[0].Model != "test-model" {
		t.Fatalf("models = %+v, want exactly [test-model]", inv.Models)
	}
	m := inv.Models[0]
	if m.Requests != 1 || m.TotalTokens != 49 || m.FirstSeen == "" || m.LastSeen == "" {
		t.Errorf("model aggregates = %+v, want 1 request / 49 tokens / seen timestamps", m)
	}
	if len(m.UpstreamNames) != 1 || m.UpstreamNames[0] != "inv-upstream" {
		t.Errorf("model upstream_names = %v, want [inv-upstream]", m.UpstreamNames)
	}
	if len(m.Owners) != 1 || m.Owners[0].OwnerType != "team" || m.Owners[0].OwnerID != team.ID {
		t.Fatalf("model owners = %+v, want exactly team %d", m.Owners, team.ID)
	}
	if m.Owners[0].OwnerName != "inv-team" || m.Owners[0].Requests != 1 || m.Owners[0].TotalTokens != 49 {
		t.Errorf("model owner = %+v, want inv-team with 1 request / 49 tokens", m.Owners[0])
	}

	if len(inv.Owners) != 1 || inv.Owners[0].OwnerName != "inv-team" {
		t.Fatalf("owners = %+v, want exactly inv-team", inv.Owners)
	}
	if len(inv.Owners[0].Models) != 1 || inv.Owners[0].Models[0] != "test-model" {
		t.Errorf("owner models = %v, want [test-model]", inv.Owners[0].Models)
	}

	if inv.Totals.Upstreams != 1 || inv.Totals.Teams != 1 || inv.Totals.ActiveKeys != 1 {
		t.Errorf("totals = %+v, want 1 upstream / 1 team / 1 active key", inv.Totals)
	}
	if inv.Totals.Requests != 1 || inv.Totals.TotalTokens != 49 {
		t.Errorf("totals = %+v, want 1 request / 49 tokens", inv.Totals)
	}

	// ── Shadow usage ─────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/inventory/shadow", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("shadow: status %d, body %s", resp.StatusCode, body)
	}
	var shadow struct {
		AllowlistViolations []struct {
			ID        int64   `json:"id"`
			Model     *string `json:"model"`
			OwnerName string  `json:"owner_name"`
			Path      string  `json:"path"`
		} `json:"allowlist_violations"`
		BlockedAttempts []struct {
			ID           int64    `json:"id"`
			Model        *string  `json:"model"`
			MatchedRules []string `json:"matched_rules"`
		} `json:"blocked_attempts"`
		FirstSeenModels []struct {
			Model         string   `json:"model"`
			Requests      int64    `json:"requests"`
			UpstreamNames []string `json:"upstream_names"`
		} `json:"first_seen_models"`
	}
	decodeRespJSON(t, resp, &shadow)

	if len(shadow.AllowlistViolations) != 1 {
		t.Fatalf("allowlist_violations = %+v, want exactly 1", shadow.AllowlistViolations)
	}
	av := shadow.AllowlistViolations[0]
	if av.Model == nil || *av.Model != "other-model" {
		t.Errorf("allowlist violation model = %v, want other-model", av.Model)
	}
	if av.OwnerName != "inv-team" {
		t.Errorf("allowlist violation owner = %q, want inv-team", av.OwnerName)
	}
	if av.Path != "/v1/chat/completions" {
		t.Errorf("allowlist violation path = %q", av.Path)
	}

	// Two blocked attempts: the allowlist violation and the keyword block.
	if len(shadow.BlockedAttempts) != 2 {
		t.Fatalf("blocked_attempts = %+v, want exactly 2", shadow.BlockedAttempts)
	}
	kinds := map[string]bool{}
	for _, b := range shadow.BlockedAttempts {
		for _, k := range b.MatchedRules {
			kinds[k] = true
		}
	}
	if !kinds["model_allowlist"] || !kinds["keyword"] {
		t.Errorf("blocked matched_rules = %v, want model_allowlist + keyword", kinds)
	}

	// Only the allowed model was ever metered → one first-seen model.
	if len(shadow.FirstSeenModels) != 1 || shadow.FirstSeenModels[0].Model != "test-model" {
		t.Fatalf("first_seen_models = %+v, want exactly [test-model]", shadow.FirstSeenModels)
	}
	fs := shadow.FirstSeenModels[0]
	if fs.Requests != 1 || len(fs.UpstreamNames) != 1 || fs.UpstreamNames[0] != "inv-upstream" {
		t.Errorf("first_seen entry = %+v, want 1 request via inv-upstream", fs)
	}

	// The audit list endpoint now exposes the attempted model too.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/audit?limit=10", nil)
	var auditResp struct {
		Events []struct {
			Verdict string  `json:"verdict"`
			Model   *string `json:"model"`
		} `json:"events"`
		Total int `json:"total"`
	}
	decodeRespJSON(t, resp, &auditResp)
	if auditResp.Total != 3 {
		t.Fatalf("audit total = %d, want 3 (1 allowed + 2 blocked)", auditResp.Total)
	}
	modelsSeen := map[string]int{}
	for _, e := range auditResp.Events {
		if e.Model != nil {
			modelsSeen[*e.Model]++
		}
	}
	if modelsSeen["test-model"] != 2 || modelsSeen["other-model"] != 1 {
		t.Errorf("audit models = %v, want test-model x2 + other-model x1", modelsSeen)
	}
}
