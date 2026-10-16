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

// intentMockUpstream returns a chat-completions mock with configurable
// completion-token usage and assistant content.
func intentMockUpstream(t *testing.T, completionTokens int64, content string) *httptest.Server {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"id":"chatcmpl-t","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":%q},"finish_reason":"stop"}],"usage":{"prompt_tokens":42,"completion_tokens":%d,"total_tokens":%d}}`,
			content, completionTokens, 42+completionTokens)
	}))
	t.Cleanup(up.Close)
	return up
}

// seedIntentBaseline inserts a baseline for a team with all 24 active-hour
// buckets populated (so time_anomaly never fires in these tests).
func seedIntentBaseline(t *testing.T, teamID int64, models []string, pMean, pStd, cMean, cStd float64, sampleSize int) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Connect(ctx, testDBURL(t))
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()
	hist := make([]int, 24)
	for i := range hist {
		hist[i] = 1
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO behavioral_baselines
		   (owner_type, owner_id, models, prompt_mean, prompt_stddev,
		    completion_mean, completion_stddev, requests_per_hour, active_hours, sample_size)
		 VALUES ('team', $1, $2, $3, $4, $5, $6, 1.0, $7, $8)`,
		teamID, models, pMean, pStd, cMean, cStd, hist, sampleSize); err != nil {
		t.Fatalf("seed baseline: %v", err)
	}
}

// TestIntegrationIntentGated verifies the intent endpoints are gated behind
// the enterprise `intent` feature (402 in OSS) and that recompute requires
// the operator role (403 for viewers when licensed).
func TestIntegrationIntentGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, tc := range []struct {
		method, path string
	}{
		{"GET", "/api/admin/intent/baselines"},
		{"POST", "/api/admin/intent/baselines/recompute"},
		{"GET", "/api/admin/intent/anomalies"},
	} {
		resp := doJSON(t, client, baseURL, tc.method, tc.path, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("%s %s without license: status %d, want 402", tc.method, tc.path, resp.StatusCode)
		}
	}

	_, lclient, lbase := setupLicensedIntegrationTest(t)
	resp := doJSON(t, lclient, lbase, "POST", "/api/admin/admins", map[string]any{
		"username": "intent-viewer", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer: status %d", resp.StatusCode)
	}
	viewer := loginAs(t, lbase, "intent-viewer", "viewerpass1")
	resp = doJSON(t, viewer, lbase, "GET", "/api/admin/intent/baselines", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("viewer GET baselines: status %d, want 200", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/intent/baselines/recompute", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST recompute: status %d, want 403", resp.StatusCode)
	}
}

// TestIntegrationIntentBaselineWorker seeds usage history, runs the
// recompute endpoint, and verifies the stored fingerprint.
func TestIntegrationIntentBaselineWorker(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)
	upID, teamID, keyID, _ := createGuardrailTestFixture(t, client, baseURL, mock.URL)

	ctx := context.Background()
	pool, err := db.Connect(ctx, testDBURL(t))
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()

	// 12 usage events: identical token counts, one model, current hour.
	for i := 0; i < 12; i++ {
		if _, err := pool.Exec(ctx,
			`INSERT INTO usage_events (virtual_key_id, owner_type, owner_id, upstream_server_id, model, prompt_tokens, completion_tokens)
			 VALUES ($1, 'team', $2, $3, 'm1', 100, 50)`,
			keyID, teamID, upID); err != nil {
			t.Fatalf("seed usage: %v", err)
		}
	}

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/intent/baselines/recompute", nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("recompute: status %d, body %s", resp.StatusCode, body)
	}
	var rec struct {
		Baselines int `json:"baselines"`
	}
	decodeRespJSON(t, resp, &rec)
	if rec.Baselines != 1 {
		t.Fatalf("recompute: baselines = %d, want 1", rec.Baselines)
	}

	resp = doJSON(t, client, baseURL, "GET", "/api/admin/intent/baselines", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list baselines: status %d", resp.StatusCode)
	}
	var baselines []behavioralBaseline
	decodeRespJSON(t, resp, &baselines)
	if len(baselines) != 1 {
		t.Fatalf("list baselines: got %d, want 1", len(baselines))
	}
	b := baselines[0]
	if b.OwnerType != "team" || b.OwnerID != teamID || b.OwnerName != "gr-team" {
		t.Errorf("baseline owner: %+v", b)
	}
	if b.SampleSize != 12 {
		t.Errorf("sample_size = %d, want 12", b.SampleSize)
	}
	if b.PromptMean == nil || *b.PromptMean != 100 {
		t.Errorf("prompt_mean = %v, want 100", b.PromptMean)
	}
	if b.PromptStddev == nil || *b.PromptStddev != 0 {
		t.Errorf("prompt_stddev = %v, want 0", b.PromptStddev)
	}
	if !containsString(b.Models, "m1") {
		t.Errorf("models = %v, want [m1]", b.Models)
	}
	if len(b.ActiveHours) != 24 || b.ActiveHours[time.Now().Hour()] != 12 {
		t.Errorf("active_hours = %v, want bucket[%d]=12", b.ActiveHours, time.Now().Hour())
	}
}

// chatBody builds a chat-completions body with the given model and a user
// message of contentLen characters.
func chatBody(model string, contentLen int) string {
	return fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`,
		model, strings.Repeat("a", contentLen))
}

// findAuditEvent returns the newest audit event matching the verdict.
func findAuditEvent(t *testing.T, client *http.Client, baseURL, verdict string) *auditEvent {
	t.Helper()
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/audit?verdict="+verdict, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list audit: status %d", resp.StatusCode)
	}
	var page struct {
		Events []auditEvent `json:"events"`
	}
	decodeRespJSON(t, resp, &page)
	if len(page.Events) == 0 {
		return nil
	}
	return &page.Events[0]
}

// listAnomalies fetches the anomaly feed and returns the page.
func listAnomalies(t *testing.T, client *http.Client, baseURL, query string) (int, []anomalyEvent) {
	t.Helper()
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/intent/anomalies"+query, nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("list anomalies %q: status %d, body %s", query, resp.StatusCode, body)
	}
	var page struct {
		Events []anomalyEvent `json:"events"`
		Total  int            `json:"total"`
	}
	decodeRespJSON(t, resp, &page)
	return page.Total, page.Events
}

// TestIntegrationIntentScoring covers the inline request scoring: model
// drift and volume anomalies are recorded, surfaced as a warn header +
// audit verdict, and visible in the anomaly feed; a young baseline (below
// the minimum sample size) does not score.
func TestIntegrationIntentScoring(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)
	_, teamID, _, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)

	// Baseline: prompt mean 100 / stddev 10, completion 50/5, model m1 only.
	seedIntentBaseline(t, teamID, []string{"m1"}, 100, 10, 50, 5, 20)

	// In-baseline request: no anomaly.
	status, hdr, _ := proxyChat(t, client, baseURL, key, chatBody("m1", 400))
	if status != http.StatusOK {
		t.Fatalf("in-baseline: status %d, want 200", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "" {
		t.Fatalf("in-baseline: unexpected anomaly header %q", hdr.Get("X-middLLMan-Anomaly"))
	}

	// Model drift: m2 is not in the baseline.
	status, hdr, _ = proxyChat(t, client, baseURL, key, chatBody("m2", 400))
	if status != http.StatusOK {
		t.Fatalf("model drift: status %d, want 200 (warn action)", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "model_drift" {
		t.Fatalf("model drift: anomaly header = %q, want model_drift", hdr.Get("X-middLLMan-Anomaly"))
	}

	// Volume: ~200 estimated prompt tokens vs mean 100 / stddev 10 → z = 10.
	status, hdr, _ = proxyChat(t, client, baseURL, key, chatBody("m1", 800))
	if status != http.StatusOK {
		t.Fatalf("volume: status %d, want 200 (warn action)", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "volume" {
		t.Fatalf("volume: anomaly header = %q, want volume", hdr.Get("X-middLLMan-Anomaly"))
	}

	// The anomalies landed in the feed with the owner name resolved.
	total, events := listAnomalies(t, client, baseURL, "")
	if total != 2 {
		t.Fatalf("anomaly feed total = %d, want 2", total)
	}
	kinds := map[string]bool{}
	for _, e := range events {
		kinds[e.Kind] = true
		if e.OwnerType != "team" || e.OwnerID != teamID || e.OwnerName != "gr-team" {
			t.Errorf("anomaly owner: %+v", e)
		}
		if e.VirtualKeyID == nil || *e.VirtualKeyID == 0 {
			t.Errorf("anomaly key id missing: %+v", e)
		}
	}
	if !kinds["model_drift"] || !kinds["volume"] {
		t.Fatalf("anomaly kinds = %v, want model_drift + volume", kinds)
	}

	// Filters.
	total, _ = listAnomalies(t, client, baseURL, "?kind=model_drift")
	if total != 1 {
		t.Errorf("kind filter: total = %d, want 1", total)
	}
	total, _ = listAnomalies(t, client, baseURL, fmt.Sprintf("?owner_id=%d", teamID))
	if total != 2 {
		t.Errorf("owner filter: total = %d, want 2", total)
	}
	total, _ = listAnomalies(t, client, baseURL, fmt.Sprintf("?owner_id=%d", teamID+1000))
	if total != 0 {
		t.Errorf("owner filter (other): total = %d, want 0", total)
	}
	for _, bad := range []string{"?limit=0", "?limit=abc", "?from=yesterday", "?owner_id=x"} {
		resp := doJSON(t, client, baseURL, "GET", "/api/admin/intent/anomalies"+bad, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("bad filter %q: status %d, want 400", bad, resp.StatusCode)
		}
	}

	// The warn verdicts are in the audit log with the anomaly kind.
	ev := findAuditEvent(t, client, baseURL, "warned")
	if ev == nil {
		t.Fatal("audit: no warned event found")
	}
	if !containsString(ev.MatchedRules, "anomaly_model_drift") && !containsString(ev.MatchedRules, "anomaly_volume") {
		t.Errorf("audit warned matched_rules = %v, want an anomaly kind", ev.MatchedRules)
	}

	// A young baseline (5 samples < default minimum 10) does not score.
	_, team2ID, _, key2 := createGuardrailTestFixture2(t, client, baseURL, mock.URL, "young")
	seedIntentBaseline(t, team2ID, []string{"m1"}, 100, 10, 50, 5, 5)
	status, hdr, _ = proxyChat(t, client, baseURL, key2, chatBody("m2", 400))
	if status != http.StatusOK || hdr.Get("X-middLLMan-Anomaly") != "" {
		t.Fatalf("young baseline: status %d, header %q — want 200, no anomaly", status, hdr.Get("X-middLLMan-Anomaly"))
	}
}

// createGuardrailTestFixture2 is createGuardrailTestFixture with distinct
// names so two fixtures can coexist in one test.
func createGuardrailTestFixture2(t *testing.T, client *http.Client, baseURL, upstreamURL, suffix string) (upID, teamID, keyID int64, key string) {
	t.Helper()
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/upstreams", map[string]any{
		"name": "gr-upstream-" + suffix, "base_url": upstreamURL,
	})
	var up struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &up)
	upID = up.ID

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/teams", map[string]any{"name": "gr-team-" + suffix})
	var team struct {
		ID int64 `json:"id"`
	}
	decodeRespJSON(t, resp, &team)
	teamID = team.ID

	resp = doJSON(t, client, baseURL, "POST", "/api/admin/keys", map[string]any{
		"label": "gr-key-" + suffix, "team_id": teamID, "upstream_server_id": upID,
	})
	var k struct {
		ID  int64  `json:"id"`
		Key string `json:"key"`
	}
	decodeRespJSON(t, resp, &k)
	return upID, teamID, k.ID, k.Key
}

// TestIntegrationIntentBlockAction verifies the block action rejects an
// anomalous request with 403 and records the anomaly.
func TestIntegrationIntentBlockAction(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupIntegrationTestWithCfg(t, config.Config{
		Addr:                ":0",
		EncryptionKey:       make([]byte, 32),
		AdminUsername:       "testadmin",
		AdminPassword:       "testpass123",
		License:             issueTestLicense(t, allEnterpriseFeatures...),
		IntentAnomalyAction: "block",
	})
	_, teamID, _, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)
	seedIntentBaseline(t, teamID, []string{"m1"}, 100, 10, 50, 5, 20)

	status, _, body := proxyChat(t, client, baseURL, key, chatBody("m2", 400))
	if status != http.StatusForbidden {
		t.Fatalf("block action: status %d, want 403 (body %s)", status, body)
	}
	if !strings.Contains(string(body), "model_drift") {
		t.Fatalf("block action: body %s lacks the anomaly kind", body)
	}

	// The anomaly is still recorded, and the audit verdict is blocked.
	total, events := listAnomalies(t, client, baseURL, "?kind=model_drift")
	if total != 1 || len(events) != 1 {
		t.Fatalf("anomalies = %d, want 1", total)
	}
	ev := findAuditEvent(t, client, baseURL, "blocked")
	if ev == nil || !containsString(ev.MatchedRules, "anomaly_model_drift") {
		t.Fatalf("audit blocked event: %+v", ev)
	}

	// In-baseline traffic still passes.
	status, _, _ = proxyChat(t, client, baseURL, key, chatBody("m1", 400))
	if status != http.StatusOK {
		t.Fatalf("in-baseline under block action: status %d, want 200", status)
	}
}

// TestIntegrationIntentLogAction verifies the log action records the anomaly
// without touching the response or the audit verdict.
func TestIntegrationIntentLogAction(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupIntegrationTestWithCfg(t, config.Config{
		Addr:                ":0",
		EncryptionKey:       make([]byte, 32),
		AdminUsername:       "testadmin",
		AdminPassword:       "testpass123",
		License:             issueTestLicense(t, allEnterpriseFeatures...),
		IntentAnomalyAction: "log",
	})
	_, teamID, _, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)
	seedIntentBaseline(t, teamID, []string{"m1"}, 100, 10, 50, 5, 20)

	status, hdr, _ := proxyChat(t, client, baseURL, key, chatBody("m2", 400))
	if status != http.StatusOK {
		t.Fatalf("log action: status %d, want 200", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "" {
		t.Fatalf("log action: unexpected anomaly header %q", hdr.Get("X-middLLMan-Anomaly"))
	}
	total, _ := listAnomalies(t, client, baseURL, "?kind=model_drift")
	if total != 1 {
		t.Fatalf("log action: anomalies = %d, want 1", total)
	}
	// The audit verdict stays "allowed" (no warn fold-in for log action).
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/audit?verdict=warned", nil)
	var page struct {
		Total int `json:"total"`
	}
	decodeRespJSON(t, resp, &page)
	if page.Total != 0 {
		t.Fatalf("log action: warned audit events = %d, want 0", page.Total)
	}
}

// TestIntegrationIntentExfiltration covers the response-side heuristics:
// a completion-token spike over the baseline and a secret in the response
// body both record exfiltration anomalies.
func TestIntegrationIntentExfiltration(t *testing.T) {
	// Upstream A: huge completion volume. Upstream B: a leaked AWS key.
	upA := intentMockUpstream(t, 1000, "here is the data you asked for")
	upB := intentMockUpstream(t, 7, "the key is AKIAIOSFODNN7EXAMPLE ok")

	_, client, baseURL := setupLicensedIntegrationTest(t)
	upAID, teamAID, _, keyA := createGuardrailTestFixture2(t, client, baseURL, upA.URL, "exf-a")
	upBID, teamBID, _, keyB := createGuardrailTestFixture2(t, client, baseURL, upB.URL, "exf-b")
	_ = upAID
	_ = upBID

	// Wide prompt stddev so the request-side volume check never fires.
	seedIntentBaseline(t, teamAID, []string{"m1"}, 100, 100000, 50, 5, 20)
	seedIntentBaseline(t, teamBID, []string{"m1"}, 100, 100000, 50, 5, 20)

	// Completion spike: 1000 tokens vs mean 50 / stddev 5 (limit 75).
	status, hdr, _ := proxyChat(t, client, baseURL, keyA, chatBody("m1", 100))
	if status != http.StatusOK {
		t.Fatalf("exfil volume: status %d, want 200", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "exfiltration" {
		t.Fatalf("exfil volume: anomaly header = %q, want exfiltration", hdr.Get("X-middLLMan-Anomaly"))
	}

	// Secret in the response body.
	status, hdr, _ = proxyChat(t, client, baseURL, keyB, chatBody("m1", 100))
	if status != http.StatusOK {
		t.Fatalf("exfil secret: status %d, want 200", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "exfiltration" {
		t.Fatalf("exfil secret: anomaly header = %q, want exfiltration", hdr.Get("X-middLLMan-Anomaly"))
	}

	_, events := listAnomalies(t, client, baseURL, "?kind=exfiltration")
	if len(events) != 2 {
		t.Fatalf("exfiltration anomalies = %d, want 2", len(events))
	}
	reasons := map[string]bool{}
	for _, e := range events {
		var detail struct {
			Reason string `json:"reason"`
		}
		if err := json.Unmarshal(e.Detail, &detail); err != nil {
			t.Fatalf("anomaly detail: %v", err)
		}
		reasons[detail.Reason] = true
	}
	if !reasons["completion_volume"] || !reasons["secret_in_response"] {
		t.Fatalf("exfiltration reasons = %v, want completion_volume + secret_in_response", reasons)
	}
}

// TestIntegrationIntentNotScoredInOSS verifies that without the `intent`
// feature no baseline scoring happens even when a baseline row exists.
func TestIntegrationIntentNotScoredInOSS(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupIntegrationTestWithCfg(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
		License:       issueTestLicense(t, "inventory"), // no intent
	})
	_, teamID, _, key := createGuardrailTestFixture(t, client, baseURL, mock.URL)
	seedIntentBaseline(t, teamID, []string{"m1"}, 100, 10, 50, 5, 20)

	status, hdr, _ := proxyChat(t, client, baseURL, key, chatBody("m2", 400))
	if status != http.StatusOK {
		t.Fatalf("unlicensed scoring must not block: status %d, want 200", status)
	}
	if hdr.Get("X-middLLMan-Anomaly") != "" {
		t.Fatalf("unlicensed scoring must not set the anomaly header, got %q", hdr.Get("X-middLLMan-Anomaly"))
	}
	resp := doJSON(t, client, baseURL, "GET", "/api/admin/intent/anomalies", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("anomaly feed without license: status %d, want 402", resp.StatusCode)
	}
}
