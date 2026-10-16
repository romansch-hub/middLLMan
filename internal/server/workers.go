package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// v3 background workers (docs/plan-v3-enterprise.md, Architecture):
// the behavioral-baseline recomputer (M6, `intent` flag, hourly) and the
// alert/SIEM forwarder (M7, `alerts` flag, polls every 5s). Both no-op
// while their feature flag is not licensed; expiry mid-run stops new work
// but never interrupts an in-flight iteration.

func (s *Server) startEnterpriseWorkers(ctx context.Context) {
	go s.baselineWorker(ctx)
	go s.alertForwarderWorker(ctx)
}

// baselineWorker recomputes behavioral baselines hourly (v3 M6).
func (s *Server) baselineWorker(ctx context.Context) {
	// First pass shortly after boot so fresh deployments have baselines.
	s.recomputeAllBaselines(ctx)
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.cachedLicenseStatus().HasFeature("intent") {
				continue
			}
			s.recomputeAllBaselines(ctx)
		}
	}
}

// recomputeAllBaselines recomputes every owner's behavioral baseline from
// the rolling 30-day window of usage_events (v3 M6). Admin-triggerable via
// POST /api/admin/intent/baselines/recompute for tests and on-demand runs.
// Returns the number of baselines upserted.
func (s *Server) recomputeAllBaselines(ctx context.Context) int {
	if !s.cachedLicenseStatus().HasFeature("intent") {
		return 0
	}
	rows, err := s.pool.Query(ctx,
		`SELECT owner_type, owner_id,
		        array_agg(DISTINCT model) FILTER (WHERE model IS NOT NULL) AS models,
		        AVG(prompt_tokens), STDDEV_POP(prompt_tokens),
		        AVG(completion_tokens), STDDEV_POP(completion_tokens),
		        COUNT(*) / 720.0,  -- requests per hour over a 30-day window
		        COUNT(*),
		        array_agg(EXTRACT(HOUR FROM created_at)::int ORDER BY EXTRACT(HOUR FROM created_at))
		 FROM usage_events
		 WHERE owner_type IN ('team', 'user') AND created_at >= now() - interval '30 days'
		 GROUP BY owner_type, owner_id`)
	if err != nil {
		log.Printf("intent: baseline recompute failed: %v", err)
		return 0
	}
	type row struct {
		ownerType string
		ownerID   int64
		models    []string
		pMean     *float64
		pStd      *float64
		cMean     *float64
		cStd      *float64
		rph       *float64
		n         int
		hours     []int
	}
	var baselines []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.ownerType, &r.ownerID, &r.models, &r.pMean, &r.pStd,
			&r.cMean, &r.cStd, &r.rph, &r.n, &r.hours); err == nil {
			baselines = append(baselines, r)
		}
	}
	rows.Close()

	upserted := 0
	for _, b := range baselines {
		// active_hours is a 24-bucket histogram of request counts per hour.
		var hist [24]int
		for _, h := range b.hours {
			if h >= 0 && h < 24 {
				hist[h]++
			}
		}
		histArr := make([]int, 24)
		copy(histArr, hist[:])
		_, err := s.pool.Exec(ctx,
			`INSERT INTO behavioral_baselines
			   (owner_type, owner_id, models, prompt_mean, prompt_stddev,
			    completion_mean, completion_stddev, requests_per_hour, active_hours,
			    sample_size, updated_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
			 ON CONFLICT (owner_type, owner_id) DO UPDATE SET
			   models = EXCLUDED.models,
			   prompt_mean = EXCLUDED.prompt_mean,
			   prompt_stddev = EXCLUDED.prompt_stddev,
			   completion_mean = EXCLUDED.completion_mean,
			   completion_stddev = EXCLUDED.completion_stddev,
			   requests_per_hour = EXCLUDED.requests_per_hour,
			   active_hours = EXCLUDED.active_hours,
			   sample_size = EXCLUDED.sample_size,
			   updated_at = now()`,
			b.ownerType, b.ownerID, b.models, b.pMean, b.pStd, b.cMean, b.cStd,
			b.rph, histArr, b.n)
		if err != nil {
			log.Printf("intent: baseline upsert failed for %s/%d: %v", b.ownerType, b.ownerID, err)
		} else {
			upserted++
		}
	}
	return upserted
}

// alertForwarderWorker polls for new audit/anomaly events every 5s and
// forwards them to enabled alert channels (v3 M7). Simple polling — no
// LISTEN/NOTIFY needed at this scale (docs/plan-v3-enterprise.md).
func (s *Server) alertForwarderWorker(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	var lastAuditID int64
	var lastAnomalyID int64
	// Seed at the current max so only NEW events are forwarded.
	_ = s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(id), 0) FROM audit_events`).Scan(&lastAuditID)
	_ = s.pool.QueryRow(ctx, `SELECT COALESCE(MAX(id), 0) FROM anomaly_events`).Scan(&lastAnomalyID)

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.cachedLicenseStatus().HasFeature("alerts") {
				continue
			}
			lastAuditID = s.forwardNewAuditEvents(ctx, lastAuditID)
			lastAnomalyID = s.forwardNewAnomalies(ctx, lastAnomalyID)
		}
	}
}

// forwardNewAuditEvents forwards audit events with id > lastID to matching
// channels and returns the new high-water mark.
func (s *Server) forwardNewAuditEvents(ctx context.Context, lastID int64) int64 {
	rows, err := s.pool.Query(ctx,
		`SELECT id, created_at, verdict, owner_type, owner_id, virtual_key_id,
		        upstream_server_id, matched_rules, method, path
		 FROM audit_events WHERE id > $1 ORDER BY id`, lastID)
	if err != nil {
		return lastID
	}
	type ev struct {
		id         int64
		createdAt  time.Time
		verdict    string
		ownerType  *string
		ownerID    *int64
		keyID      *int64
		upstreamID *int64
		rules      []string
		method     string
		path       string
	}
	var events []ev
	for rows.Next() {
		var e ev
		if err := rows.Scan(&e.id, &e.createdAt, &e.verdict, &e.ownerType, &e.ownerID,
			&e.keyID, &e.upstreamID, &e.rules, &e.method, &e.path); err == nil {
			events = append(events, e)
			if e.id > lastID {
				lastID = e.id
			}
		}
	}
	rows.Close()
	for _, e := range events {
		s.dispatchAlert(ctx, "audit", e.verdict, map[string]any{
			"id": e.id, "created_at": e.createdAt.UTC().Format(time.RFC3339),
			"verdict": e.verdict, "method": e.method, "path": e.path,
			"owner_type": strVal(e.ownerType), "owner_id": int64PtrVal(e.ownerID),
			"virtual_key_id": int64PtrVal(e.keyID), "upstream_server_id": int64PtrVal(e.upstreamID),
			"matched_rules": e.rules,
		})
	}
	return lastID
}

// forwardNewAnomalies forwards anomaly events with id > lastID.
func (s *Server) forwardNewAnomalies(ctx context.Context, lastID int64) int64 {
	rows, err := s.pool.Query(ctx,
		`SELECT id, created_at, owner_type, owner_id, virtual_key_id, kind, score
		 FROM anomaly_events WHERE id > $1 ORDER BY id`, lastID)
	if err != nil {
		return lastID
	}
	type ev struct {
		id        int64
		createdAt time.Time
		ownerType string
		ownerID   int64
		keyID     *int64
		kind      string
		score     float64
	}
	var events []ev
	for rows.Next() {
		var e ev
		if err := rows.Scan(&e.id, &e.createdAt, &e.ownerType, &e.ownerID, &e.keyID, &e.kind, &e.score); err == nil {
			events = append(events, e)
			if e.id > lastID {
				lastID = e.id
			}
		}
	}
	rows.Close()
	for _, e := range events {
		s.dispatchAlert(ctx, "anomaly", "anomaly", map[string]any{
			"id": e.id, "created_at": e.createdAt.UTC().Format(time.RFC3339),
			"kind": e.kind, "score": e.score,
			"owner_type": e.ownerType, "owner_id": e.ownerID,
			"virtual_key_id": int64PtrVal(e.keyID),
		})
	}
	return lastID
}

// dispatchAlert sends an event to every enabled channel whose event filter
// matches, with 3 retries and exponential backoff. Never blocks the proxy:
// it runs on the forwarder goroutine only.
func (s *Server) dispatchAlert(ctx context.Context, source, eventType string, payload map[string]any) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, url_encrypted, events FROM alert_channels WHERE enabled = true`)
	if err != nil {
		return
	}
	type ch struct {
		id     int64
		name   string
		urlEnc string
		events []string
	}
	var channels []ch
	for rows.Next() {
		var c ch
		if err := rows.Scan(&c.id, &c.name, &c.urlEnc, &c.events); err == nil {
			channels = append(channels, c)
		}
	}
	rows.Close()

	for _, c := range channels {
		if !containsString(c.events, eventType) {
			continue
		}
		url, err := crypto.Decrypt(s.cfg.EncryptionKey, c.urlEnc)
		if err != nil {
			log.Printf("alerts: channel %d: cannot decrypt URL: %v", c.id, err)
			continue
		}
		body, _ := json.Marshal(map[string]any{
			"source":      "middllman",
			"event":       eventType,
			"channel":     c.name,
			"occurred_at": time.Now().UTC().Format(time.RFC3339),
			"payload":     payload,
			// Slack-compatible shape for chat channels.
			"text": alertSlackText(source, eventType, payload),
		})
		go s.postWithRetry(ctx, c.id, url, body)
	}
}

// alertSlackText renders a one-line Slack-compatible summary.
func alertSlackText(source, eventType string, payload map[string]any) string {
	switch source {
	case "anomaly":
		return "middLLMan anomaly: " + strVal2(payload["kind"]) +
			" (score " + formatFloat(payload["score"]) + ") owner " +
			strVal2(payload["owner_type"]) + "/" + itoa(int64Of(payload["owner_id"]))
	default:
		return "middLLMan guardrail event: " + eventType +
			" " + strVal2(payload["method"]) + " " + strVal2(payload["path"])
	}
}

// deliverAlert POSTs body to url once and returns the HTTP status.
func deliverAlert(ctx context.Context, url string, body []byte) (int, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// postWithRetry POSTs the payload with 3 retries and exponential backoff,
// then records last_fired_at.
func (s *Server) postWithRetry(ctx context.Context, channelID int64, url string, body []byte) {
	backoff := time.Second
	for attempt := 0; attempt < 3; attempt++ {
		status, err := deliverAlert(ctx, url, body)
		if err == nil && status >= 200 && status < 300 {
			_, _ = s.pool.Exec(context.Background(),
				`UPDATE alert_channels SET last_fired_at = now() WHERE id = $1`, channelID)
			return
		}
		if attempt < 2 {
			time.Sleep(backoff)
			backoff *= 2
		}
	}
	log.Printf("alerts: channel %d: delivery failed after 3 attempts", channelID)
}

func strVal2(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func int64Of(v any) int64 {
	if n, ok := v.(int64); ok {
		return n
	}
	if n, ok := v.(float64); ok {
		return int64(n)
	}
	return 0
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func formatFloat(v any) string {
	if f, ok := v.(float64); ok {
		return strconv.FormatFloat(f, 'f', 2, 64)
	}
	return "0"
}

func int64PtrVal(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}
