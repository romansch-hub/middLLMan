package server

import (
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/romansch-hub/middLLMan/internal/config"
)

// v2.5 Milestone E integration tests (docs/plan-v2.5-industry-parity.md):
// E1 reserved minimum shares (`qos_reservations`), E2 upstream-spend
// budgets (`upstream_budgets`), E3 priority-tier management
// (`tier_management`).

// createUpstreamFixture creates an upstream pointing at the given mock URL
// and returns its ID.
func createUpstreamFixture(t *testing.T, client *http.Client, baseURL, name, upstreamURL string, extra map[string]any) int64 {
	t.Helper()
	body := map[string]any{"name": name, "base_url": upstreamURL}
	for k, v := range extra {
		body[k] = v
	}
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", body)
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create upstream %s: status %d, body %s", name, resp.StatusCode, b)
	}
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)
	return up.ID
}

// TestIntegrationQoSGatesOSS verifies the v2.5 E features are gated on OSS:
// the upstream-budget and priority-tier APIs return 402, setting a reserved
// share on a budget returns 402, and a custom tier name is rejected.
func TestIntegrationQoSGatesOSS(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, tc := range []struct {
		method string
		path   string
	}{
		{"GET", "/api/admin/upstream-budgets"},
		{"POST", "/api/admin/upstream-budgets"},
		{"DELETE", "/api/admin/upstream-budgets/1"},
		{"GET", "/api/admin/priority-tiers"},
		{"POST", "/api/admin/priority-tiers"},
		{"PATCH", "/api/admin/priority-tiers/1"},
		{"DELETE", "/api/admin/priority-tiers/1"},
		{"GET", "/api/admin/priority-tiers/audit"},
	} {
		resp := doJSON(t, client, baseURL, tc.method, tc.path, map[string]any{})
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("%s %s without license: status %d, want 402", tc.method, tc.path, resp.StatusCode)
		}
	}

	// A reserved share on a budget is gated too.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "gated-team"})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type": "team", "owner_id": team.ID, "tokens_limit": 1000,
		"period": "monthly", "reserved_share": 0.5,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("budget with reserved_share without license: status %d, want 402", resp.StatusCode)
	}

	// A custom tier name is not resolvable without the license.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "custom-tier-team", "priority_tier": "gold",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("custom tier without license: status %d, want 400", resp.StatusCode)
	}
}

// TestIntegrationUpstreamBudgetEnforced proves v2.5 E2: the platform spend
// cap on an upstream rejects with the standard 429 header set once the
// period's consumption reaches the limit; a per-model row wins over the
// all-models row; the cap applies on queue bypass too; deletion lifts it.
func TestIntegrationUpstreamBudgetEnforced(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	upID := createUpstreamFixture(t, client, baseURL, "spend-upstream", upstream.URL, nil)
	_, key := createTeamAndKey(t, client, baseURL, "spend-team", upID)

	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`

	// Validation: positive limit, valid period, existing upstream.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": upID, "tokens_limit": 0, "period": "monthly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("tokens_limit=0: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": upID, "tokens_limit": 10, "period": "yearly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("period=yearly: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": 99999, "tokens_limit": 10, "period": "monthly",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown upstream: status %d, want 400", resp.StatusCode)
	}

	// All-models budget of 10 tokens: the first request (49 tokens) is
	// allowed, the second is rejected.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": upID, "tokens_limit": 10, "period": "monthly",
	})
	var ub struct {
		ID          int64   `json:"id"`
		Model       *string `json:"model"`
		TokensLimit int64   `json:"tokens_limit"`
		Consumed    int64   `json:"consumed"`
	}
	decodeRespJSON(t, resp, &ub)
	if ub.ID == 0 || ub.Model != nil || ub.TokensLimit != 10 {
		t.Fatalf("create upstream budget: %+v", ub)
	}

	status, _, _ := proxyChat(t, client, baseURL, key, chatBody)
	if status != http.StatusOK {
		t.Fatalf("first request: status %d, want 200 (0 < 10 consumed)", status)
	}
	status, hdr, body := proxyChat(t, client, baseURL, key, chatBody)
	if status != http.StatusTooManyRequests {
		t.Fatalf("second request: status %d, want 429 (49 >= 10 consumed)", status)
	}
	if got := hdr.Get("X-RateLimit-Limit"); got != "10" {
		t.Errorf("X-RateLimit-Limit = %q, want 10", got)
	}
	if got := hdr.Get("Retry-After"); got == "" {
		t.Error("Retry-After header missing on upstream-budget rejection")
	}
	if !strings.Contains(string(body), "upstream spend budget exceeded") {
		t.Errorf("body = %s, want 'upstream spend budget exceeded'", body)
	}

	// List shows the consumption.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/upstream-budgets", nil)
	var ubs []struct {
		UpstreamServerID int64   `json:"upstream_server_id"`
		Model            *string `json:"model"`
		Consumed         int64   `json:"consumed"`
		UsageRatio       float64 `json:"usage_ratio"`
	}
	decodeRespJSON(t, resp, &ubs)
	if len(ubs) != 1 || ubs[0].Consumed != 49 {
		t.Fatalf("list upstream budgets = %+v, want one row with consumed=49", ubs)
	}
	if math.Abs(ubs[0].UsageRatio-4.9) > 0.01 {
		t.Errorf("usage_ratio = %v, want 4.9", ubs[0].UsageRatio)
	}

	// A per-model budget wins over the exhausted all-models row: "other-model"
	// has its own consumption (0), so its first request is allowed.
	otherBody := `{"model":"other-model","messages":[{"role":"user","content":"hi"}]}`
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": upID, "model": "other-model", "tokens_limit": 40, "period": "monthly",
	})
	var ubModel struct {
		ID    int64   `json:"id"`
		Model *string `json:"model"`
	}
	decodeRespJSON(t, resp, &ubModel)
	if ubModel.Model == nil || *ubModel.Model != "other-model" {
		t.Fatalf("create per-model budget: model = %v", ubModel.Model)
	}
	status, _, _ = proxyChat(t, client, baseURL, key, otherBody)
	if status != http.StatusOK {
		t.Errorf("other-model first request: status %d, want 200 (per-model row wins, 0 < 40)", status)
	}
	status, _, _ = proxyChat(t, client, baseURL, key, otherBody)
	if status != http.StatusTooManyRequests {
		t.Errorf("other-model second request: status %d, want 429 (49 >= 40)", status)
	}
	// The all-models row still governs test-model.
	status, _, _ = proxyChat(t, client, baseURL, key, chatBody)
	if status != http.StatusTooManyRequests {
		t.Errorf("test-model after spend: status %d, want 429", status)
	}

	// The spend cap applies on queue bypass too.
	bypassUpID := createUpstreamFixture(t, client, baseURL, "bypass-upstream", upstream.URL, map[string]any{
		"queue_bypass": true,
	})
	_, bypassKey := createTeamAndKey(t, client, baseURL, "bypass-team", bypassUpID)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/upstream-budgets", map[string]any{
		"upstream_server_id": bypassUpID, "tokens_limit": 10, "period": "monthly",
	})
	resp.Body.Close()
	status, _, _ = proxyChat(t, client, baseURL, bypassKey, chatBody)
	if status != http.StatusOK {
		t.Errorf("bypass first request: status %d, want 200", status)
	}
	status, _, _ = proxyChat(t, client, baseURL, bypassKey, chatBody)
	if status != http.StatusTooManyRequests {
		t.Errorf("bypass second request: status %d, want 429 (spend cap applies on bypass)", status)
	}

	// Deleting the budget lifts the cap.
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/upstream-budgets/%d", ub.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete budget: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/upstream-budgets/%d", ub.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete budget again: status %d, want 404", resp.StatusCode)
	}
	status, _, _ = proxyChat(t, client, baseURL, key, chatBody)
	if status != http.StatusOK {
		t.Errorf("after delete: status %d, want 200 (no all-models budget; per-model row only matches other-model)", status)
	}
}

// TestIntegrationReservedShareWeight proves v2.5 E1: the reserved share is an
// additive floor term in the fair-share weight — visible in the budgets API
// and in the X-middLLMan-Weight header, and it wins the queue over an
// equal-decay owner without a reservation.
func TestIntegrationReservedShareWeight(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	upID := createUpstreamFixture(t, client, baseURL, "res-upstream", upstream.URL, nil)
	teamAID, keyA := createTeamAndKey(t, client, baseURL, "res-team-a", upID)
	teamBID, keyB := createTeamAndKey(t, client, baseURL, "res-team-b", upID)

	// Both teams: 50-token monthly budget; team A additionally reserves 0.5.
	for _, tc := range []struct {
		teamID  int64
		reserve float64
	}{
		{teamAID, 0.5},
		{teamBID, 0},
	} {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
			"owner_type": "team", "owner_id": tc.teamID, "tokens_limit": 50,
			"period": "monthly", "reserved_share": tc.reserve,
		})
		var b struct {
			ReservedShare float64 `json:"reserved_share"`
		}
		decodeRespJSON(t, resp, &b)
		if b.ReservedShare != tc.reserve {
			t.Fatalf("team %d: reserved_share = %v, want %v", tc.teamID, b.ReservedShare, tc.reserve)
		}
	}

	// Burn 49 of 50 tokens per team (ratio 0.98 → fair-share base 0.52).
	chatBody := `{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`
	for _, key := range []string{keyA, keyB} {
		status, _, _ := proxyChat(t, client, baseURL, key, chatBody)
		if status != http.StatusOK {
			t.Fatalf("setup request: status %d, want 200", status)
		}
	}

	// Budgets API: the reservation lifts the current weight by exactly the
	// reserved share.
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
	var budgets []struct {
		OwnerID       int64   `json:"owner_id"`
		ReservedShare float64 `json:"reserved_share"`
		CurrentWeight float64 `json:"current_weight"`
	}
	decodeRespJSON(t, resp, &budgets)
	weights := map[int64]float64{}
	for _, b := range budgets {
		weights[b.OwnerID] = b.CurrentWeight
	}
	if math.Abs(weights[teamAID]-1.02) > 0.01 {
		t.Errorf("team A current_weight = %v, want ~1.02 (0.52 fair share + 0.5 reservation)", weights[teamAID])
	}
	if math.Abs(weights[teamBID]-0.52) > 0.01 {
		t.Errorf("team B current_weight = %v, want ~0.52 (no reservation)", weights[teamBID])
	}

	// End to end through the queue: with one concurrency slot occupied, the
	// reserved team's request is dispatched before the unreserved team's.
	receivedBodies := make(chan string, 8)
	release := make(chan struct{})
	blocking := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBodies <- string(body)
		<-release
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
			"usage":{"prompt_tokens":42,"completion_tokens":7,"total_tokens":49}}`)
	}))
	t.Cleanup(blocking.Close)

	qUpID := createUpstreamFixture(t, client, baseURL, "res-queue-upstream", blocking.URL, map[string]any{
		"max_concurrent_requests": 1,
	})
	// Dance keys for the same teams on the blocking upstream (budgets and
	// consumption live on the team, so the weights carry over).
	danceKey := func(teamID int64, label string) string {
		t.Helper()
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
			"label": label, "team_id": teamID, "upstream_server_id": qUpID,
		})
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create dance key %s: status %d, body %s", label, resp.StatusCode, b)
		}
		var k struct {
			Key string `json:"key"`
		}
		decodeRespJSON(t, resp, &k)
		return k.Key
	}
	qKeyA := danceKey(teamAID, "res-queue-a")
	qKeyB := danceKey(teamBID, "res-queue-b")
	_, qKeyC := createTeamAndKey(t, client, baseURL, "res-queue-c", qUpID) // blocker, no budget

	proxyReq := func(key, marker string) (*http.Response, error) {
		body := `{"model":"test-model","messages":[{"role":"user","content":"` + marker + `"}]}`
		req, err := http.NewRequest("POST", baseURL+"/v1/chat/completions", strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+key)
		return client.Do(req)
	}

	// The blocker occupies the single slot.
	blockerDone := make(chan *http.Response, 1)
	go func() {
		r, err := proxyReq(qKeyC, "blocker")
		if err != nil {
			t.Errorf("blocker request: %v", err)
		}
		blockerDone <- r
	}()
	select {
	case <-receivedBodies:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream never received the blocker request")
	}

	// Both teams queue behind the blocker.
	doneA := make(chan *http.Response, 1)
	doneB := make(chan *http.Response, 1)
	go func() {
		r, err := proxyReq(qKeyA, "team-a")
		if err != nil {
			t.Errorf("team A request: %v", err)
		}
		doneA <- r
	}()
	go func() {
		r, err := proxyReq(qKeyB, "team-b")
		if err != nil {
			t.Errorf("team B request: %v", err)
		}
		doneB <- r
	}()
	time.Sleep(300 * time.Millisecond) // let both requests enqueue

	close(release)

	select {
	case r := <-blockerDone:
		if r == nil {
			t.Fatal("blocker request failed")
		}
		if r.StatusCode != http.StatusOK {
			t.Errorf("blocker status = %d, want 200", r.StatusCode)
		}
		r.Body.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("blocker did not finish")
	}
	var respA, respB *http.Response
	select {
	case respA = <-doneA:
	case <-time.After(5 * time.Second):
		t.Fatal("team A request did not finish")
	}
	select {
	case respB = <-doneB:
	case <-time.After(5 * time.Second):
		t.Fatal("team B request did not finish")
	}
	if respA == nil || respB == nil {
		t.Fatal("a queued request failed")
	}

	if respA.StatusCode != http.StatusOK || respB.StatusCode != http.StatusOK {
		t.Fatalf("queue dance statuses: A=%d B=%d, want 200/200", respA.StatusCode, respB.StatusCode)
	}
	if got := respA.Header.Get("X-middLLMan-Weight"); math.Abs(parseWeightHeader(t, got)-1.02) > 0.01 {
		t.Errorf("team A weight header = %q, want ~1.02 (reservation applied on the proxy path)", got)
	}
	if got := respB.Header.Get("X-middLLMan-Weight"); math.Abs(parseWeightHeader(t, got)-0.52) > 0.01 {
		t.Errorf("team B weight header = %q, want ~0.52", got)
	}
	respA.Body.Close()
	respB.Body.Close()

	// Dispatch order at the upstream: blocker (consumed above), then team A
	// (reserved), then team B.
	first := <-receivedBodies
	second := <-receivedBodies
	if !strings.Contains(first, "team-a") {
		t.Errorf("first queued dispatch = %q, want the reserved team A request", first)
	}
	if !strings.Contains(second, "team-b") {
		t.Errorf("second queued dispatch = %q, want team B request", second)
	}
}

func parseWeightHeader(t *testing.T, v string) float64 {
	t.Helper()
	var f float64
	if _, err := fmt.Sscanf(v, "%g", &f); err != nil {
		t.Fatalf("parse weight header %q: %v", v, err)
	}
	return f
}

// TestIntegrationPriorityTiers proves v2.5 E3 (gated half): custom tier CRUD,
// team assignment by custom name, reserved-slot materialization into the E1
// reserved share (re-resolved when the team's keys change), tier-change
// audit, and delete protection for tiers in use.
func TestIntegrationPriorityTiers(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Custom tier name on an unlicensed-path validation: unknown tier → 400.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "no-such-tier", "priority_tier": "platinum",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown tier: status %d, want 400", resp.StatusCode)
	}

	// Create a custom tier.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{
		"name": "gold", "multiplier": 3, "reserved_slots": 0,
	})
	var gold struct {
		ID            int64   `json:"id"`
		Name          string  `json:"name"`
		Multiplier    float64 `json:"multiplier"`
		ReservedSlots int     `json:"reserved_slots"`
	}
	decodeRespJSON(t, resp, &gold)
	if gold.ID == 0 || gold.Name != "gold" || gold.Multiplier != 3 {
		t.Fatalf("create tier gold: %+v", gold)
	}

	// Validation: built-in name collision, bad multiplier, duplicate name.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{"name": "high", "multiplier": 5})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("built-in tier name: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{"name": "silver", "multiplier": 0})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("multiplier=0: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{"name": "gold", "multiplier": 4})
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("duplicate tier name: status %d, want 409", resp.StatusCode)
	}

	// Patch the tier definition.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/priority-tiers/%d", gold.ID), map[string]any{
		"multiplier": 4,
	})
	decodeRespJSON(t, resp, &gold)
	if gold.Multiplier != 4 {
		t.Errorf("after patch: multiplier = %v, want 4", gold.Multiplier)
	}

	// Assign the custom tier to a team.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "gold-team", "priority_tier": "gold",
	})
	var goldTeam struct {
		ID                 int64   `json:"id"`
		PriorityTier       string  `json:"priority_tier"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &goldTeam)
	if goldTeam.PriorityTier != "gold" || goldTeam.PriorityMultiplier != 4 {
		t.Fatalf("team with custom tier: %+v, want gold / 4", goldTeam)
	}

	// The tier-change audit recorded the assignment (old = NULL).
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/priority-tiers/audit?team_id=%d", goldTeam.ID), nil)
	var audit []struct {
		TeamID        int64    `json:"team_id"`
		OldMultiplier *float64 `json:"old_multiplier"`
		NewMultiplier float64  `json:"new_multiplier"`
		ChangedByName string   `json:"changed_by_name"`
	}
	decodeRespJSON(t, resp, &audit)
	if len(audit) != 1 || audit[0].OldMultiplier != nil || audit[0].NewMultiplier != 4 {
		t.Fatalf("audit after assignment = %+v, want one row old=nil new=4", audit)
	}
	if audit[0].ChangedByName != "testadmin" {
		t.Errorf("changed_by_name = %q, want testadmin", audit[0].ChangedByName)
	}

	// Reassign to a built-in tier: the multiplier changes, the audit grows.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/teams/%d", goldTeam.ID), map[string]any{
		"name": "gold-team", "priority_tier": "high",
	})
	var updated struct {
		PriorityTier       string  `json:"priority_tier"`
		PriorityMultiplier float64 `json:"priority_multiplier"`
	}
	decodeRespJSON(t, resp, &updated)
	if updated.PriorityTier != "high" || updated.PriorityMultiplier != 2 {
		t.Errorf("after reassign: %+v, want high / 2", updated)
	}
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/priority-tiers/audit?team_id=%d", goldTeam.ID), nil)
	decodeRespJSON(t, resp, &audit)
	if len(audit) != 2 {
		t.Fatalf("audit len = %d, want 2", len(audit))
	}
	// Newest first (ORDER BY id DESC).
	if audit[0].OldMultiplier == nil || *audit[0].OldMultiplier != 4 || audit[0].NewMultiplier != 2 {
		t.Errorf("latest audit row = %+v, want old=4 new=2", audit[0])
	}

	// A tier in use cannot be deleted: reassign the team to gold first (the
	// audit check above left it on the built-in "high").
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/teams/%d", goldTeam.ID), map[string]any{
		"name": "gold-team", "priority_tier": "gold",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("reassign to gold: status %d", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/priority-tiers/%d", gold.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Errorf("delete tier in use: status %d, want 409", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/teams/%d", goldTeam.ID), map[string]any{
		"name": "gold-team", "priority_tier": "low",
	})
	resp.Body.Close()
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/priority-tiers/%d", gold.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete unused tier: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/priority-tiers/%d", gold.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete deleted tier: status %d, want 404", resp.StatusCode)
	}

	// Reserved slots materialize into the E1 reserved share, resolved against
	// the concurrency of the upstreams serving the team's keys — re-resolved
	// when the first key is created (the team had no keys at assignment).
	upID := createUpstreamFixture(t, client, baseURL, "tier-upstream", upstream.URL, map[string]any{
		"max_concurrent_requests": 4,
	})
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{
		"name": "plat", "multiplier": 5, "reserved_slots": 2,
	})
	var plat struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &plat)

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "plat-team", "priority_tier": "plat",
	})
	var platTeam struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &platTeam)

	findBudget := func(teamID int64) (reserved float64, weight float64, found bool) {
		t.Helper()
		resp := doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
		var budgets []struct {
			OwnerID       int64   `json:"owner_id"`
			ReservedShare float64 `json:"reserved_share"`
			CurrentWeight float64 `json:"current_weight"`
		}
		decodeRespJSON(t, resp, &budgets)
		for _, b := range budgets {
			if b.OwnerID == teamID {
				return b.ReservedShare, b.CurrentWeight, true
			}
		}
		return 0, 0, false
	}

	// No keys yet: no concurrency to reserve against → share 0.
	reserved, weight, found := findBudget(platTeam.ID)
	if !found {
		t.Fatal("no budget row for plat team")
	}
	if reserved != 0 {
		t.Errorf("reserved_share before keys = %v, want 0 (no keys yet)", reserved)
	}
	if math.Abs(weight-5.0) > 0.01 {
		t.Errorf("weight before keys = %v, want 5.0 (tier multiplier only)", weight)
	}

	// Create the team's key: 2 reserved slots of 4 concurrent → share 0.5,
	// and the weight becomes multiplier + reservation.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "plat-key", "team_id": platTeam.ID, "upstream_server_id": upID,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("create plat key: status %d", resp.StatusCode)
	}
	reserved, weight, _ = findBudget(platTeam.ID)
	if math.Abs(reserved-0.5) > 0.001 {
		t.Errorf("reserved_share after key create = %v, want 0.5 (2 slots / 4 concurrent)", reserved)
	}
	if math.Abs(weight-5.5) > 0.01 {
		t.Errorf("weight after key create = %v, want 5.5 (5 tier + 0.5 reservation)", weight)
	}
}

// TestIntegrationReservationIgnoredWithoutQosReservations proves the gate
// separation: a tier's reserved slots are materialized (tier_management) but
// only enforced as a weight floor with the qos_reservations license.
func TestIntegrationReservationIgnoredWithoutQosReservations(t *testing.T) {
	upstream := mockUpstream(t)
	_, client, baseURL := setupIntegrationTestWithCfg(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
		License:       issueTestLicense(t, "tier_management"),
	})

	upID := createUpstreamFixture(t, client, baseURL, "gate-upstream", upstream.URL, map[string]any{
		"max_concurrent_requests": 4,
	})
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/priority-tiers", map[string]any{
		"name": "plat", "multiplier": 5, "reserved_slots": 2,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		t.Fatalf("create tier: status %d", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{
		"name": "plat-team", "priority_tier": "plat",
	})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "plat-key", "team_id": team.ID, "upstream_server_id": upID,
	})
	resp.Body.Close()

	// The reserved share is materialized (tier_management) …
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/budgets", nil)
	var budgets []struct {
		OwnerID       int64   `json:"owner_id"`
		ReservedShare float64 `json:"reserved_share"`
		CurrentWeight float64 `json:"current_weight"`
	}
	decodeRespJSON(t, resp, &budgets)
	if len(budgets) != 1 {
		t.Fatalf("budgets = %+v, want one row", budgets)
	}
	if math.Abs(budgets[0].ReservedShare-0.5) > 0.001 {
		t.Errorf("reserved_share = %v, want 0.5 (materialized by the tier)", budgets[0].ReservedShare)
	}
	// … but without qos_reservations it is not a weight floor.
	if math.Abs(budgets[0].CurrentWeight-5.0) > 0.01 {
		t.Errorf("current_weight = %v, want 5.0 (reservation not enforced without qos_reservations)", budgets[0].CurrentWeight)
	}

	// And the reserved_share field itself stays gated.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/budgets", map[string]any{
		"owner_type": "team", "owner_id": team.ID, "tokens_limit": 1000,
		"period": "monthly", "reserved_share": 0.5,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Errorf("reserved_share field without qos_reservations: status %d, want 402", resp.StatusCode)
	}
}
