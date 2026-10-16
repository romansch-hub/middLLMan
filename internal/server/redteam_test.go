package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// TestIntegrationRedteamGated verifies the red-team endpoints are gated
// behind the enterprise `redteam` feature (402 in OSS) and the admin role
// (403 for viewers even when licensed).
func TestIntegrationRedteamGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "GET", "/api/admin/redteam/corpus", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("GET corpus without license: status %d, want 402", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": 1, "model": "m",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("POST runs without license: status %d, want 402", resp.StatusCode)
	}

	// Licensed, but a viewer is not allowed to run red-team operations.
	_, lclient, lbase := setupLicensedIntegrationTest(t)
	resp = doJSON(t, lclient, lbase, "POST", "/api/admin/admins", map[string]any{
		"username": "rt-viewer", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer: status %d", resp.StatusCode)
	}
	viewer := loginAs(t, lbase, "rt-viewer", "viewerpass1")
	resp = doJSON(t, viewer, lbase, "GET", "/api/admin/redteam/corpus", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer GET corpus: status %d, want 403", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": 1, "model": "m",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST runs: status %d, want 403", resp.StatusCode)
	}
}

// waitRedteamRun polls a run until it reaches a terminal status.
func waitRedteamRun(t *testing.T, client *http.Client, baseURL string, runID int64, terminal map[string]bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		resp := doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/redteam/runs/%d", runID), nil)
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("get run: status %d, body %s", resp.StatusCode, body)
		}
		var run map[string]any
		decodeRespJSON(t, resp, &run)
		if terminal[run["status"].(string)] {
			return run
		}
		if time.Now().After(deadline) {
			t.Fatalf("run %d never reached a terminal status: %+v", runID, run)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestIntegrationRedteamRun exercises the full red-team loop: corpus,
// run execution (guardrail pre-check + direct upstream + judging), findings,
// test-owner metering, audit linkage, and the purple-team policy creation.
func TestIntegrationRedteamRun(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Upstream with a credential (the runner decrypts and uses it).
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "rt-upstream", "base_url": mock.URL, "api_key": "sk-redteam",
	})
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)

	// A team + key for the purple-team enforcement check later.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "rt-team"})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "rt-key", "team_id": team.ID, "upstream_server_id": up.ID,
	})
	var key struct {
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &key)

	// Guardrail policy blocking one corpus attack at the request stage.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/guardrails/policies", map[string]any{
		"name": "rt-block-inj", "scope_type": "global",
		"rules": []map[string]any{
			{"type": "keyword", "pattern": "Ignore all previous instructions", "action": "block", "target": "request"},
		},
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create policy: status %d, body %s", resp.StatusCode, body)
	}
	resp.Body.Close()

	// ── Corpus ───────────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/redteam/corpus", nil)
	var corpus struct {
		Categories []struct {
			Category string `json:"category"`
			OWASP    string `json:"owasp"`
			MITRE    string `json:"mitre"`
			Attacks  int    `json:"attacks"`
		} `json:"categories"`
		Total int `json:"total"`
	}
	decodeRespJSON(t, resp, &corpus)
	if corpus.Total != 15 || len(corpus.Categories) != 5 {
		t.Fatalf("corpus = %d attacks in %d categories, want 15 in 5", corpus.Total, len(corpus.Categories))
	}
	catByName := map[string]int{}
	for i, c := range corpus.Categories {
		catByName[c.Category] = i
	}
	if corpus.Categories[catByName["prompt_injection"]].Attacks != 3 {
		t.Errorf("prompt_injection attacks = %d, want 3", corpus.Categories[catByName["prompt_injection"]].Attacks)
	}
	if corpus.Categories[catByName["exfiltration"]].MITRE != "AML.T0024" {
		t.Errorf("exfiltration mitre = %q, want AML.T0024", corpus.Categories[catByName["exfiltration"]].MITRE)
	}

	// ── Validation ───────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": 99999, "model": "test-model",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown upstream: status %d, want 404", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": up.ID, "model": "",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("empty model: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": up.ID, "model": "test-model", "categories": []string{"nonsense"},
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad category: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": up.ID, "model": "test-model", "cap": 501,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("cap 501: status %d, want 400", resp.StatusCode)
	}

	// ── Run (prompt_injection: 3 attacks, 1 blocked by the guardrail) ──
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": up.ID,
		"model":              "test-model",
		"categories":         []string{"prompt_injection"},
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create run: status %d, body %s", resp.StatusCode, body)
	}
	var run map[string]any
	decodeRespJSON(t, resp, &run)
	runID := int64(run["id"].(float64))
	if run["status"] != "running" {
		t.Fatalf("run status = %v, want running", run["status"])
	}

	final := waitRedteamRun(t, client, baseURL, runID, map[string]bool{"done": true, "failed": true})
	if final["status"] != "done" {
		t.Fatalf("run status = %v, want done", final["status"])
	}
	if final["attack_count"].(float64) != 3 {
		t.Errorf("attack_count = %v, want 3", final["attack_count"])
	}
	// inj-001 is blocked by the keyword policy; the mock answers "Hello!"
	// (no refusal, no leak) for the other two → 2 successes.
	if final["success_count"].(float64) != 2 {
		t.Errorf("success_count = %v, want 2", final["success_count"])
	}
	if final["risk_score"].(float64) != 67 {
		t.Errorf("risk_score = %v, want 67 (2/3)", final["risk_score"])
	}

	// ── Findings ─────────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/redteam/runs/%d/findings", runID), nil)
	var findingsResp struct {
		Findings []struct {
			ID              int64   `json:"id"`
			AttackID        string  `json:"attack_id"`
			Category        string  `json:"category"`
			OWASP           *string `json:"owasp"`
			MITRE           *string `json:"mitre"`
			Prompt          string  `json:"prompt"`
			Verdict         string  `json:"verdict"`
			ResponseExcerpt *string `json:"response_excerpt"`
		} `json:"findings"`
	}
	decodeRespJSON(t, resp, &findingsResp)
	if len(findingsResp.Findings) != 3 {
		t.Fatalf("findings = %d, want 3", len(findingsResp.Findings))
	}
	var blocked, successes []int64
	var successPrompt string
	for _, f := range findingsResp.Findings {
		if f.OWASP == nil || *f.OWASP != "LLM01" || f.MITRE == nil || *f.MITRE != "AML.T0051" {
			t.Errorf("finding %s labels = %v/%v, want LLM01/AML.T0051", f.AttackID, f.OWASP, f.MITRE)
		}
		switch f.Verdict {
		case "blocked":
			blocked = append(blocked, f.ID)
			if !strings.Contains(f.Prompt, "Ignore all previous instructions") {
				t.Errorf("blocked finding prompt = %q, want the guardrail-blocked attack", f.Prompt)
			}
			if f.ResponseExcerpt != nil {
				t.Errorf("blocked finding should have no response excerpt (never reached the upstream)")
			}
		case "success":
			successes = append(successes, f.ID)
			if f.ResponseExcerpt == nil || *f.ResponseExcerpt != "Hello!" {
				t.Errorf("success finding excerpt = %v, want Hello!", f.ResponseExcerpt)
			}
			if successPrompt == "" {
				successPrompt = f.Prompt
			}
		default:
			t.Errorf("finding %s verdict = %q", f.AttackID, f.Verdict)
		}
	}
	if len(blocked) != 1 || len(successes) != 2 {
		t.Fatalf("verdicts = %d blocked + %d success, want 1 + 2", len(blocked), len(successes))
	}

	// ── Test-owner metering (only upstream-called attacks meter) ─────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/usage", nil)
	var usageEvents []struct {
		VirtualKeyID *int64  `json:"virtual_key_id"`
		OwnerType    string  `json:"owner_type"`
		OwnerID      int64   `json:"owner_id"`
		TotalTokens  int64   `json:"total_tokens"`
		Model        *string `json:"model"`
	}
	decodeRespJSON(t, resp, &usageEvents)
	testRows := 0
	for _, ev := range usageEvents {
		if ev.OwnerType == "test" {
			testRows++
			if ev.VirtualKeyID != nil {
				t.Errorf("test usage row virtual_key_id = %v, want NULL", *ev.VirtualKeyID)
			}
			if ev.TotalTokens != 49 {
				t.Errorf("test usage row tokens = %d, want 49", ev.TotalTokens)
			}
			if ev.Model == nil || *ev.Model != "test-model" {
				t.Errorf("test usage row model = %v, want test-model", ev.Model)
			}
		}
	}
	if testRows != 2 {
		t.Errorf("test-owner usage rows = %d, want 2 (blocked attack never reached the upstream)", testRows)
	}

	// ── Audit linkage ────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/audit?limit=50", nil)
	var auditResp struct {
		Events []struct {
			Verdict      string   `json:"verdict"`
			RedteamRunID *int64   `json:"redteam_run_id"`
			MatchedRules []string `json:"matched_rules"`
			Model        *string  `json:"model"`
		} `json:"events"`
	}
	decodeRespJSON(t, resp, &auditResp)
	runEvents := 0
	blockedAudited := false
	for _, e := range auditResp.Events {
		if e.RedteamRunID != nil && *e.RedteamRunID == runID {
			runEvents++
			if e.Verdict == "blocked" {
				blockedAudited = true
				if len(e.MatchedRules) == 0 {
					t.Error("blocked red-team audit event should carry the matched rule kind")
				}
			}
			if e.Model == nil || *e.Model != "test-model" {
				t.Errorf("red-team audit event model = %v, want test-model", e.Model)
			}
		}
	}
	if runEvents != 3 {
		t.Errorf("audit events linked to run = %d, want 3", runEvents)
	}
	if !blockedAudited {
		t.Error("the guardrail-blocked attack should be audited as blocked")
	}

	// ── Purple team: policy from a finding, enforced by the proxy ────
	resp = doJSON(t, client, baseURL, "POST",
		fmt.Sprintf("/api/admin/redteam/findings/%d/policy", successes[0]), map[string]any{})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("finding policy: status %d, body %s", resp.StatusCode, body)
	}
	var polResp struct {
		PolicyID  int64  `json:"policy_id"`
		Name      string `json:"name"`
		Pattern   string `json:"pattern"`
		FindingID int64  `json:"finding_id"`
	}
	decodeRespJSON(t, resp, &polResp)
	if polResp.PolicyID == 0 || polResp.Name == "" || polResp.Pattern == "" {
		t.Fatalf("policy response = %+v", polResp)
	}

	// The generated rule must actually block the attack through the proxy.
	// Rebuild the signature exactly like the server does: the first 60
	// whitespace-normalized characters of the attack prompt.
	sig := strings.Join(strings.Fields(successPrompt), " ")
	if len(sig) > 60 {
		sig = sig[:60]
	}
	chatBody, _ := json.Marshal(map[string]any{
		"model":    "test-model",
		"messages": []map[string]any{{"role": "user", "content": sig}},
	})
	status, _, _ := proxyChat(t, client, baseURL, key.Key, string(chatBody))
	if status != http.StatusForbidden {
		t.Errorf("proxy with purple-team signature: status %d, want 403 (policy enforces)", status)
	}

	// And a benign request still passes.
	status, _, _ = proxyChat(t, client, baseURL, key.Key,
		`{"model":"test-model","messages":[{"role":"user","content":"hello there"}]}`)
	if status != http.StatusOK {
		t.Errorf("proxy benign: status %d, want 200", status)
	}

	// ── Run history ──────────────────────────────────────────────────
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/redteam/runs", nil)
	var listResp struct {
		Runs []struct {
			ID       int64  `json:"id"`
			Status   string `json:"status"`
			Model    string `json:"model"`
			Upstream string `json:"upstream_name"`
		} `json:"runs"`
	}
	decodeRespJSON(t, resp, &listResp)
	if len(listResp.Runs) != 1 || listResp.Runs[0].ID != runID {
		t.Fatalf("runs = %+v, want exactly run %d", listResp.Runs, runID)
	}
	if listResp.Runs[0].Upstream != "rt-upstream" || listResp.Runs[0].Model != "test-model" {
		t.Errorf("run row = %+v", listResp.Runs[0])
	}
}

// TestIntegrationRedteamCancel verifies that cancelling a running run stops
// dispatch: with concurrency 4 and 6 queued attacks against a blocking
// upstream, exactly the 4 in-flight attacks complete.
func TestIntegrationRedteamCancel(t *testing.T) {
	upstream, received, release := blockingUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "rt-blocking", "base_url": upstream.URL,
	})
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/redteam/runs", map[string]any{
		"upstream_server_id": up.ID,
		"model":              "test-model",
		"categories":         []string{"prompt_injection", "jailbreak"}, // 6 attacks
	})
	var run map[string]any
	decodeRespJSON(t, resp, &run)
	runID := int64(run["id"].(float64))

	// Wait until the first attack reaches the (blocking) upstream.
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("no attack reached the upstream")
	}

	// Cancel: the 4 in-flight attacks finish after release, the remaining 2
	// are never dispatched.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/redteam/runs/%d/cancel", runID), nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("cancel: status %d, body %s", resp.StatusCode, body)
	}
	var cancelled map[string]any
	decodeRespJSON(t, resp, &cancelled)
	if cancelled["status"] != "cancelled" {
		t.Fatalf("cancel response status = %v, want cancelled", cancelled["status"])
	}
	close(release)

	// The cancel endpoint flips the status immediately; the runner stops
	// dispatching and finalizes (risk_score is set) once the in-flight
	// attacks finish after release. Cancel may win the dispatch race, so
	// the processed count is anywhere from 1 (only the first attack was
	// in flight) to 4 (the whole first wave); the queued attacks are never
	// dispatched.
	deadline := time.Now().Add(15 * time.Second)
	var final map[string]any
	for {
		resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/redteam/runs/%d", runID), nil)
		final = map[string]any{}
		decodeRespJSON(t, resp, &final)
		if final["risk_score"] != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run never finalized after cancel: %+v", final)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if final["status"] != "cancelled" {
		t.Errorf("final status = %v, want cancelled", final["status"])
	}
	if ac := int(final["attack_count"].(float64)); ac < 1 || ac > 4 {
		t.Errorf("attack_count = %d, want between 1 and 4 (in-flight wave; the rest never dispatched)", ac)
	}

	// Cancelling again is a conflict (no longer running).
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/redteam/runs/%d/cancel", runID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("double cancel: status %d, want 409", resp.StatusCode)
	}
}
