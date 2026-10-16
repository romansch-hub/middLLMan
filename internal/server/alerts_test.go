package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/db"
)

// webhookRecorder is an httptest server that records POST bodies.
type webhookRecorder struct {
	*httptest.Server
	mu     sync.Mutex
	bodies [][]byte
}

func newWebhookRecorder(t *testing.T, status int) *webhookRecorder {
	t.Helper()
	r := &webhookRecorder{}
	r.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		r.mu.Lock()
		r.bodies = append(r.bodies, b)
		r.mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(r.Server.Close)
	return r
}

func (r *webhookRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.bodies)
}

func (r *webhookRecorder) last() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.bodies) == 0 {
		return nil
	}
	return r.bodies[len(r.bodies)-1]
}

// waitFor polls until the recorder has at least n deliveries.
func (r *webhookRecorder) waitFor(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r.count() >= n {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("webhook: got %d deliveries, want >= %d", r.count(), n)
}

// TestIntegrationAlertsGated verifies the alert-channel endpoints are gated
// behind the enterprise `alerts` feature (402 in OSS) and that writes
// require the operator role (403 for viewers when licensed).
func TestIntegrationAlertsGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/admin/alert-channels", nil},
		{"POST", "/api/admin/alert-channels", map[string]any{"name": "x", "url": "https://example.com/hook"}},
		{"PATCH", "/api/admin/alert-channels/1", map[string]any{"name": "y"}},
		{"DELETE", "/api/admin/alert-channels/1", nil},
		{"POST", "/api/admin/alert-channels/1/test", nil},
	} {
		resp := doJSON(t, client, baseURL, tc.method, tc.path, tc.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("%s %s without license: status %d, want 402", tc.method, tc.path, resp.StatusCode)
		}
	}

	_, lclient, lbase := setupLicensedIntegrationTest(t)
	resp := doJSON(t, lclient, lbase, "POST", "/api/admin/admins", map[string]any{
		"username": "alert-viewer", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer: status %d", resp.StatusCode)
	}
	viewer := loginAs(t, lbase, "alert-viewer", "viewerpass1")
	resp = doJSON(t, viewer, lbase, "GET", "/api/admin/alert-channels", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("viewer GET channels: status %d, want 200", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/alert-channels", map[string]any{
		"name": "x", "url": "https://example.com/hook",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST channel: status %d, want 403", resp.StatusCode)
	}
}

// TestIntegrationAlertChannelCRUD covers validation, create (default event
// filter), list (URL never exposed), partial update, and delete.
func TestIntegrationAlertChannelCRUD(t *testing.T) {
	rec := newWebhookRecorder(t, 200)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Validation errors.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"empty name", map[string]any{"url": "https://example.com/h"}},
		{"bad url", map[string]any{"name": "c", "url": "ftp://example.com"}},
		{"no host", map[string]any{"name": "c", "url": "https://"}},
		{"bad event type", map[string]any{"name": "c", "url": "https://example.com/h", "events": []string{"allowed"}}},
		{"empty events", map[string]any{"name": "c", "url": "https://example.com/h", "events": []string{}}},
	} {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels", tc.body)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, resp.StatusCode, body)
		}
	}

	// Create with the event filter omitted: defaults to all four types.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels", map[string]any{
		"name": "slack-alerts", "url": rec.URL + "/hook?token=sekrit",
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("create channel: status %d, body %s", resp.StatusCode, body)
	}
	var ch alertChannel
	decodeRespJSON(t, resp, &ch)
	if ch.ID == 0 || ch.Name != "slack-alerts" || !ch.HasURL || !ch.Enabled {
		t.Fatalf("create channel: unexpected %+v", ch)
	}
	if len(ch.Events) != 4 {
		t.Fatalf("default events = %v, want all 4 types", ch.Events)
	}

	// The URL is never returned (not even encrypted).
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/alert-channels", nil)
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(raw), "sekrit") {
		t.Fatalf("list leaked the webhook URL: %s", raw)
	}
	var channels []alertChannel
	if err := json.Unmarshal(raw, &channels); err != nil {
		t.Fatalf("decode channels: %v", err)
	}
	if len(channels) != 1 {
		t.Fatalf("list channels: got %d, want 1", len(channels))
	}

	// Partial update: rename + restrict events + disable.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/alert-channels/%d", ch.ID), map[string]any{
		"name": "siem", "events": []string{"blocked"}, "enabled": false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch channel: status %d", resp.StatusCode)
	}
	var patched alertChannel
	decodeRespJSON(t, resp, &patched)
	if patched.Name != "siem" || patched.Enabled || len(patched.Events) != 1 || patched.Events[0] != "blocked" {
		t.Fatalf("patched channel: %+v", patched)
	}

	// The URL survives a URL-less patch: the test fire still reaches it.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/alert-channels/%d/test", ch.ID), nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("test fire after patch: status %d, body %s", resp.StatusCode, body)
	}
	rec.waitFor(t, 1)

	// Patch validation + unknown id.
	resp = doJSON(t, client, baseURL, "PATCH", fmt.Sprintf("/api/admin/alert-channels/%d", ch.ID), map[string]any{
		"url": "not-a-url",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("patch bad url: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "PATCH", "/api/admin/alert-channels/999999", map[string]any{"name": "x"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("patch unknown id: status %d, want 404", resp.StatusCode)
	}

	// Delete.
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/alert-channels/%d", ch.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Errorf("delete: status %d, want 204", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "DELETE", fmt.Sprintf("/api/admin/alert-channels/%d", ch.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("delete again: status %d, want 404", resp.StatusCode)
	}
}

// TestIntegrationAlertTestFire covers the synchronous test-fire endpoint:
// success updates last_fired_at; a failing endpoint reports the status.
func TestIntegrationAlertTestFire(t *testing.T) {
	recOK := newWebhookRecorder(t, 200)
	recFail := newWebhookRecorder(t, 500)
	_, client, baseURL := setupLicensedIntegrationTest(t)

	resp := doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels", map[string]any{
		"name": "ok", "url": recOK.URL, "events": []string{"blocked"},
	})
	var chOK alertChannel
	decodeRespJSON(t, resp, &chOK)
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels", map[string]any{
		"name": "fail", "url": recFail.URL, "events": []string{"blocked"},
	})
	var chFail alertChannel
	decodeRespJSON(t, resp, &chFail)

	// Success.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/alert-channels/%d/test", chOK.ID), nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("test fire: status %d, body %s", resp.StatusCode, body)
	}
	var fired struct {
		Delivered bool `json:"delivered"`
		Status    int  `json:"status"`
	}
	decodeRespJSON(t, resp, &fired)
	if !fired.Delivered || fired.Status != 200 {
		t.Fatalf("test fire response: %+v", fired)
	}
	recOK.waitFor(t, 1)
	body := recOK.last()
	var payload map[string]any
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatalf("webhook body: %v", err)
	}
	if payload["event"] != "test" || payload["channel"] != "ok" {
		t.Errorf("webhook payload: %v", payload)
	}
	if payload["text"] == "" || payload["payload"] == nil {
		t.Errorf("webhook payload missing slack-compatible fields: %v", payload)
	}

	// last_fired_at was recorded.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/alert-channels", nil)
	var channels []alertChannel
	decodeRespJSON(t, resp, &channels)
	for _, c := range channels {
		if c.ID == chOK.ID && c.LastFiredAt == nil {
			t.Errorf("last_fired_at not set after successful test fire")
		}
		if c.ID == chFail.ID && c.LastFiredAt != nil {
			t.Errorf("last_fired_at set after failed test fire")
		}
	}

	// Failing endpoint: 502 with the upstream status.
	resp = doJSON(t, client, baseURL, "POST", fmt.Sprintf("/api/admin/alert-channels/%d/test", chFail.ID), nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("test fire (failing): status %d, want 502", resp.StatusCode)
	}
	var failed struct {
		Delivered bool `json:"delivered"`
		Status    int  `json:"status"`
	}
	decodeRespJSON(t, resp, &failed)
	if failed.Delivered || failed.Status != 500 {
		t.Errorf("test fire (failing) response: %+v", failed)
	}

	// Unknown channel.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels/999999/test", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("test fire unknown id: status %d, want 404", resp.StatusCode)
	}
}

// TestIntegrationAlertForwarder drives the forwarder pass directly: audit
// and anomaly events are dispatched to channels whose filter matches,
// filtered-out and disabled channels get nothing, and the high-water mark
// prevents re-delivery.
func TestIntegrationAlertForwarder(t *testing.T) {
	recA := newWebhookRecorder(t, 200) // wants blocked + anomaly
	recB := newWebhookRecorder(t, 200) // wants warned only
	recC := newWebhookRecorder(t, 200) // disabled

	_, server, client, baseURL := setupIntegrationTestWithServer(t, config.Config{
		Addr:          ":0",
		EncryptionKey: make([]byte, 32),
		AdminUsername: "testadmin",
		AdminPassword: "testpass123",
		License:       issueTestLicense(t, allEnterpriseFeatures...),
	})

	mk := func(name, url string, events []string, enabled bool) int64 {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/alert-channels", map[string]any{
			"name": name, "url": url, "events": events, "enabled": enabled,
		})
		if resp.StatusCode != http.StatusCreated {
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			t.Fatalf("create channel %s: status %d, body %s", name, resp.StatusCode, body)
		}
		var c alertChannel
		decodeRespJSON(t, resp, &c)
		return c.ID
	}
	mk("chan-a", recA.URL, []string{"blocked", "anomaly"}, true)
	mk("chan-b", recB.URL, []string{"warned"}, true)
	mk("chan-c", recC.URL, []string{"blocked", "warned", "masked", "anomaly"}, false)

	ctx := context.Background()
	pool, err := db.Connect(ctx, testDBURL(t))
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()

	// One blocked + one allowed audit event, one anomaly event. Sequences
	// are not reset by TRUNCATE, so capture the ids (the forwarder tracks
	// high-water marks, not counts).
	var blockedAuditID, allowedAuditID, anomalyID int64
	if err := pool.QueryRow(ctx,
		`INSERT INTO audit_events (owner_type, owner_id, method, path, verdict, matched_rules)
		 VALUES ('team', 1, 'POST', '/v1/chat/completions', 'blocked', ARRAY['keyword:x'])
		 RETURNING id`).Scan(&blockedAuditID); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`INSERT INTO audit_events (owner_type, owner_id, method, path, verdict)
		 VALUES ('team', 1, 'POST', '/v1/chat/completions', 'allowed')
		 RETURNING id`).Scan(&allowedAuditID); err != nil {
		t.Fatalf("seed audit: %v", err)
	}
	if err := pool.QueryRow(ctx,
		`INSERT INTO anomaly_events (owner_type, owner_id, kind, score, detail)
		 VALUES ('team', 1, 'volume', 4.2, '{"z":4.2}')
		 RETURNING id`).Scan(&anomalyID); err != nil {
		t.Fatalf("seed anomaly: %v", err)
	}

	// Forward pass: the blocked audit event + the anomaly reach chan-a;
	// the allowed event matches no channel; chan-b/chan-c get nothing.
	lastAudit := server.forwardNewAuditEvents(ctx, 0)
	lastAnomaly := server.forwardNewAnomalies(ctx, 0)
	if lastAudit != allowedAuditID || lastAnomaly != anomalyID {
		t.Fatalf("high-water marks: audit=%d (want %d), anomaly=%d (want %d)",
			lastAudit, allowedAuditID, lastAnomaly, anomalyID)
	}
	_ = blockedAuditID
	recA.waitFor(t, 2)

	var auditPayload, anomalyPayload map[string]any
	recA.mu.Lock()
	for _, b := range recA.bodies {
		var p map[string]any
		_ = json.Unmarshal(b, &p)
		switch p["event"] {
		case "blocked":
			auditPayload = p
		case "anomaly":
			anomalyPayload = p
		}
	}
	recA.mu.Unlock()
	if auditPayload == nil {
		t.Fatal("chan-a: no blocked audit event delivered")
	}
	ap, _ := auditPayload["payload"].(map[string]any)
	if ap["verdict"] != "blocked" || ap["path"] != "/v1/chat/completions" {
		t.Errorf("audit payload: %v", ap)
	}
	if auditPayload["text"] == "" {
		t.Errorf("audit payload missing slack text: %v", auditPayload)
	}
	if anomalyPayload == nil {
		t.Fatal("chan-a: no anomaly event delivered")
	}
	np, _ := anomalyPayload["payload"].(map[string]any)
	if np["kind"] != "volume" || np["owner_type"] != "team" {
		t.Errorf("anomaly payload: %v", np)
	}

	// Filtered-out and disabled channels got nothing.
	time.Sleep(300 * time.Millisecond)
	if recB.count() != 0 {
		t.Errorf("chan-b (warned only) got %d deliveries, want 0", recB.count())
	}
	if recC.count() != 0 {
		t.Errorf("chan-c (disabled) got %d deliveries, want 0", recC.count())
	}

	// A second pass with the high-water marks delivers nothing new.
	server.forwardNewAuditEvents(ctx, lastAudit)
	server.forwardNewAnomalies(ctx, lastAnomaly)
	time.Sleep(300 * time.Millisecond)
	if recA.count() != 2 {
		t.Errorf("chan-a after re-pass: %d deliveries, want 2 (no duplicates)", recA.count())
	}

	// New events after the high-water mark are picked up.
	if _, err := pool.Exec(ctx,
		`INSERT INTO audit_events (owner_type, owner_id, method, path, verdict)
		 VALUES ('team', 1, 'POST', '/v1/chat/completions', 'blocked')`); err != nil {
		t.Fatalf("seed audit 2: %v", err)
	}
	server.forwardNewAuditEvents(ctx, lastAudit)
	recA.waitFor(t, 3)
}
