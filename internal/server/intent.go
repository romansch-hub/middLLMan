package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/romansch-hub/middLLMan/internal/guardrails"
)

// v3 M6: intent & anomaly detection — docs/plan-v3-enterprise.md milestone 6.
// Gate: `intent`.
//
//	GET  /api/admin/intent/baselines            fingerprints per owner
//	POST /api/admin/intent/baselines/recompute  recompute now (operator)
//	GET  /api/admin/intent/anomalies            anomaly feed (filterable)
//
// The hourly baseline worker lives in workers.go (recomputeAllBaselines).
// Inline scoring runs in the proxy hot path right after the v2 guardrails:
// one indexed row read (behavioral_baselines) + pure arithmetic. Anomalies
// are recorded in anomaly_events (tailed by the M7 alert forwarder) and,
// depending on MLLM_INTENT_ANOMALY_ACTION, surfaced as an audit verdict +
// X-middLLMan-Anomaly response header (warn) or rejected with 403 (block).
// Exfiltration heuristics run on the response: completion tokens beyond
// sigma * stddev over the baseline, or a response body matching the v2
// secret/PII detector library, record an exfiltration anomaly.

// behavioralBaseline is the stored fingerprint for one owner (team/user).
type behavioralBaseline struct {
	OwnerType        string    `json:"owner_type"`
	OwnerID          int64     `json:"owner_id"`
	OwnerName        string    `json:"owner_name,omitempty"`
	Models           []string  `json:"models"`
	PromptMean       *float64  `json:"prompt_mean"`
	PromptStddev     *float64  `json:"prompt_stddev"`
	CompletionMean   *float64  `json:"completion_mean"`
	CompletionStddev *float64  `json:"completion_stddev"`
	RequestsPerHour  *float64  `json:"requests_per_hour"`
	ActiveHours      []int     `json:"active_hours"` // 24-bucket histogram
	SampleSize       int       `json:"sample_size"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// anomalyEvent is one row of the anomaly feed.
type anomalyEvent struct {
	ID           int64           `json:"id"`
	OwnerType    string          `json:"owner_type"`
	OwnerID      int64           `json:"owner_id"`
	OwnerName    string          `json:"owner_name,omitempty"`
	VirtualKeyID *int64          `json:"virtual_key_id"`
	Kind         string          `json:"kind"`
	Score        float64         `json:"score"`
	Detail       json.RawMessage `json:"detail"`
	CreatedAt    time.Time       `json:"created_at"`
}

// Fixed scores for the categorical (non-z-score) signals, in sigma-like
// units so they sort naturally against the volume z-score in the feed.
const (
	modelDriftScore  = 3.0
	timeAnomalyScore = 2.5
)

// loadBaseline reads one owner's fingerprint. Returns (nil, nil) when the
// owner has no baseline yet.
func (s *Server) loadBaseline(ctx context.Context, ownerType string, ownerID int64) (*behavioralBaseline, error) {
	var b behavioralBaseline
	var models []string
	var activeHours []int
	err := s.pool.QueryRow(ctx,
		`SELECT owner_type, owner_id, models, prompt_mean, prompt_stddev,
		        completion_mean, completion_stddev, requests_per_hour,
		        active_hours, sample_size, updated_at
		 FROM behavioral_baselines WHERE owner_type = $1 AND owner_id = $2`,
		ownerType, ownerID,
	).Scan(&b.OwnerType, &b.OwnerID, &models, &b.PromptMean, &b.PromptStddev,
		&b.CompletionMean, &b.CompletionStddev, &b.RequestsPerHour,
		&activeHours, &b.SampleSize, &b.UpdatedAt)
	if err != nil {
		if err.Error() == "no rows in result set" {
			return nil, nil
		}
		return nil, err
	}
	b.Models = models
	b.ActiveHours = activeHours
	return &b, nil
}

// scoreIntentRequest compares a live request against the owner's baseline.
// Returns the strongest triggered signal (kind, score, detail); kind is ""
// when nothing triggers or the baseline is too young to score against.
// Categorical signals (model drift, active-hours deviation) always trigger;
// the volume z-score is gated by threshold.
func (s *Server) scoreIntentRequest(ctx context.Context, ownerType string, ownerID, keyID int64, model string, promptTokens int64) (kind string, score float64, detail map[string]any) {
	b, err := s.loadBaseline(ctx, ownerType, ownerID)
	if err != nil {
		log.Printf("intent: baseline lookup failed, skipping scoring: %v", err)
		return "", 0, nil
	}
	if b == nil || b.SampleSize < s.cfg.IntentMinSamples {
		return "", 0, nil
	}

	// Volume: prompt tokens far from the baseline mean.
	if b.PromptMean != nil && b.PromptStddev != nil && *b.PromptStddev > 0 {
		z := absFloat(float64(promptTokens)-*b.PromptMean) / *b.PromptStddev
		if z >= s.cfg.IntentAnomalyThreshold {
			return "volume", z, map[string]any{
				"prompt_tokens": promptTokens, "mean": *b.PromptMean,
				"stddev": *b.PromptStddev, "z": round2(z), "threshold": s.cfg.IntentAnomalyThreshold,
			}
		}
	}

	// Model drift: a model the owner never used before.
	if model != "" && len(b.Models) > 0 && !containsString(b.Models, model) {
		return "model_drift", modelDriftScore, map[string]any{
			"model": model, "baseline_models": b.Models,
		}
	}

	// Time anomaly: a request in an hour the owner never used.
	if h := time.Now().Hour(); len(b.ActiveHours) == 24 && b.ActiveHours[h] == 0 {
		return "time_anomaly", timeAnomalyScore, map[string]any{
			"hour": h, "active_hours": b.ActiveHours,
		}
	}
	return "", 0, nil
}

// recordAnomaly inserts one anomaly_events row. Anomaly recording never
// fails the request: errors are logged and dropped.
func (s *Server) recordAnomaly(ctx context.Context, ownerType string, ownerID, keyID int64, kind string, score float64, detail map[string]any) {
	var keyArg any
	if keyID != 0 {
		keyArg = keyID
	}
	detailJSON, err := json.Marshal(detail)
	if err != nil {
		detailJSON = json.RawMessage(`{}`)
	}
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO anomaly_events (owner_type, owner_id, virtual_key_id, kind, score, detail)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		ownerType, ownerID, keyArg, kind, score, detailJSON); err != nil {
		log.Printf("intent: anomaly record failed (%s/%d %s): %v", ownerType, ownerID, kind, err)
	}
}

// applyIntentVerdict folds an inline anomaly into the audit row and, for
// the warn action, the response header. Returns true when the request must
// be rejected (block action).
func (s *Server) applyIntentVerdict(w http.ResponseWriter, audit *auditRecord, gr *proxyGuardrails, kind string, score float64) bool {
	kindTag := "anomaly_" + kind
	switch s.cfg.IntentAnomalyAction {
	case "block":
		audit.addVerdict(guardrails.VerdictBlock, []string{kindTag})
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error":   "request flagged as anomalous by intent analysis",
			"anomaly": kind, "score": round2(score),
		})
		return true
	case "log":
		// anomaly_events row only; the audit verdict stays as-is.
	default: // "warn"
		audit.addVerdict(guardrails.VerdictWarn, []string{kindTag})
		w.Header().Set("X-middLLMan-Anomaly", kind)
		if gr != nil {
			if gr.header == "" {
				gr.header = guardrailHeaderValue(guardrails.VerdictWarn, []string{kindTag})
			} else {
				gr.header += "," + guardrailHeaderValue(guardrails.VerdictWarn, []string{kindTag})
			}
		}
	}
	return false
}

// scoreAndRecordIntent is the proxy hot-path entry point: score the request
// against the baseline, record the anomaly, and apply the configured
// verdict. Returns true when the request must be rejected.
func (s *Server) scoreAndRecordIntent(w http.ResponseWriter, ctx context.Context, ownerType string, ownerID, keyID int64, model string, promptTokens int64, audit *auditRecord, gr *proxyGuardrails) bool {
	kind, score, detail := s.scoreIntentRequest(ctx, ownerType, ownerID, keyID, model, promptTokens)
	if kind == "" {
		return false
	}
	s.recordAnomaly(ctx, ownerType, ownerID, keyID, kind, score, detail)
	return s.applyIntentVerdict(w, audit, gr, kind, score)
}

// cachedLeakJudge compiles the v2 secret + PII detector library once; the
// engine is immutable after compilation and safe for concurrent use.
var cachedLeakJudge = sync.OnceValue(func() *guardrails.Engine {
	e, err := leakJudgeEngine()
	if err != nil {
		return nil
	}
	return e
})

// checkExfiltration runs the response-side heuristics (v3 M6): completion
// tokens beyond sigma*stddev over the baseline, or a response body matching
// the secret/PII detector library. Records exfiltration anomalies and folds
// a warn verdict into the audit row. body may be nil (streaming) to skip the
// content check. Returns true when at least one anomaly was recorded. Never
// fails the request.
func (s *Server) checkExfiltration(ctx context.Context, keyID int64, ownerType string, ownerID int64, completionTokens int64, body []byte, audit *auditRecord) bool {
	b, err := s.loadBaseline(ctx, ownerType, ownerID)
	if err != nil {
		log.Printf("intent: exfiltration baseline lookup failed, skipping: %v", err)
		return false
	}
	if b == nil || b.SampleSize < s.cfg.IntentMinSamples {
		return false
	}
	recorded := false

	// Volume spike: completion tokens far above the baseline.
	if b.CompletionMean != nil && b.CompletionStddev != nil && *b.CompletionStddev > 0 {
		limit := *b.CompletionMean + s.cfg.IntentExfiltrationSigma**b.CompletionStddev
		if float64(completionTokens) > limit {
			score := absFloat(float64(completionTokens)-*b.CompletionMean) / *b.CompletionStddev
			s.recordAnomaly(ctx, ownerType, ownerID, keyID, "exfiltration", score, map[string]any{
				"reason":            "completion_volume",
				"completion_tokens": completionTokens, "mean": *b.CompletionMean,
				"stddev": *b.CompletionStddev, "sigma": s.cfg.IntentExfiltrationSigma,
				"z": round2(score),
			})
			if audit != nil {
				audit.addVerdict(guardrails.VerdictWarn, []string{"anomaly_exfiltration"})
			}
			recorded = true
		}
	}

	// Content leak: the response body matches a secret/PII detector.
	if len(body) > 0 && int64(len(body)) <= s.cfg.GuardrailsMaxBodyBytes {
		judge := cachedLeakJudge()
		if judge == nil {
			log.Print("intent: leak judge unavailable")
			return recorded
		}
		_, findings, _ := judge.InspectResponse(body)
		if len(findings) > 0 {
			kinds := guardrails.KindsOf(findings)
			s.recordAnomaly(ctx, ownerType, ownerID, keyID, "exfiltration", modelDriftScore, map[string]any{
				"reason":    "secret_in_response",
				"detectors": kinds,
			})
			if audit != nil {
				audit.addVerdict(guardrails.VerdictWarn, []string{"anomaly_exfiltration"})
			}
			recorded = true
		}
	}
	return recorded
}

// ── Admin API ────────────────────────────────────────────────────────

const intentBaselineColumns = `owner_type, owner_id, models, prompt_mean, prompt_stddev,
	completion_mean, completion_stddev, requests_per_hour, active_hours,
	sample_size, updated_at`

func scanIntentBaseline(row interface{ Scan(...any) error }) (behavioralBaseline, error) {
	var b behavioralBaseline
	var models []string
	var hours []int
	err := row.Scan(&b.OwnerType, &b.OwnerID, &models, &b.PromptMean, &b.PromptStddev,
		&b.CompletionMean, &b.CompletionStddev, &b.RequestsPerHour, &hours,
		&b.SampleSize, &b.UpdatedAt)
	if err == nil {
		b.Models = models
		b.ActiveHours = hours
	}
	return b, err
}

// resolveIntentOwnerNames batch-resolves owner display names in place.
func (s *Server) resolveIntentOwnerNames(ctx context.Context, baselines []behavioralBaseline) {
	teamIDs := map[int64]struct{}{}
	userIDs := map[int64]struct{}{}
	for _, b := range baselines {
		switch b.OwnerType {
		case "team":
			teamIDs[b.OwnerID] = struct{}{}
		case "user":
			userIDs[b.OwnerID] = struct{}{}
		}
	}
	names := map[string]map[int64]string{}
	if len(teamIDs) > 0 {
		names["team"] = s.namesFor(ctx, "teams", "name", teamIDs)
	}
	if len(userIDs) > 0 {
		names["user"] = s.namesFor(ctx, "users", "email", userIDs)
	}
	for i := range baselines {
		if m, ok := names[baselines[i].OwnerType]; ok {
			baselines[i].OwnerName = m[baselines[i].OwnerID]
		}
	}
}

// namesFor loads id->name for the given table/column over an id set.
func (s *Server) namesFor(ctx context.Context, table, column string, ids map[int64]struct{}) map[int64]string {
	out := map[int64]string{}
	if len(ids) == 0 {
		return out
	}
	idList := make([]int64, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, `+column+` FROM `+table+` WHERE id = ANY($1)`, idList)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err == nil {
			out[id] = name
		}
	}
	return out
}

// listIntentBaselines serves GET /api/admin/intent/baselines.
func (s *Server) listIntentBaselines(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+intentBaselineColumns+` FROM behavioral_baselines ORDER BY owner_type, owner_id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	baselines := []behavioralBaseline{}
	for rows.Next() {
		b, err := scanIntentBaseline(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		baselines = append(baselines, b)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.resolveIntentOwnerNames(r.Context(), baselines)
	writeJSON(w, http.StatusOK, baselines)
}

// recomputeIntentBaselines serves POST /api/admin/intent/baselines/recompute
// (synchronous, so operators and tests see the result immediately).
func (s *Server) recomputeIntentBaselines(w http.ResponseWriter, r *http.Request) {
	n := s.recomputeAllBaselines(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"baselines": n})
}

// listIntentAnomalies serves GET /api/admin/intent/anomalies with filters
// owner_type, owner_id, kind, from, to (RFC3339), limit, offset.
func (s *Server) listIntentAnomalies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	conds := []string{}
	args := []any{}
	add := func(cond string, v any) {
		args = append(args, v)
		conds = append(conds, cond+"$"+strconv.Itoa(len(args)))
	}
	if v := q.Get("owner_type"); v != "" {
		add("owner_type = ", v)
	}
	if v := q.Get("owner_id"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner_id must be an integer"})
			return
		}
		add("owner_id = ", n)
	}
	if v := q.Get("kind"); v != "" {
		add("kind = ", v)
	}
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from must be RFC3339"})
			return
		}
		add("created_at >= ", t)
	}
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to must be RFC3339"})
			return
		}
		add("created_at <= ", t)
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "limit must be between 1 and 1000"})
			return
		}
		limit = n
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "offset must be a non-negative integer"})
			return
		}
		offset = n
	}

	var total int
	if err := s.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM anomaly_events`+where, args...).Scan(&total); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	qargs := append(append([]any{}, args...), limit, offset)
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, owner_type, owner_id, virtual_key_id, kind, score, detail, created_at
		 FROM anomaly_events`+where+` ORDER BY created_at DESC, id DESC LIMIT $`+
			strconv.Itoa(len(qargs)-1)+` OFFSET $`+strconv.Itoa(len(qargs)), qargs...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	events := []anomalyEvent{}
	for rows.Next() {
		var e anomalyEvent
		if err := rows.Scan(&e.ID, &e.OwnerType, &e.OwnerID, &e.VirtualKeyID,
			&e.Kind, &e.Score, &e.Detail, &e.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	// Resolve owner names for the page.
	page := make([]behavioralBaseline, 0, len(events))
	for _, e := range events {
		page = append(page, behavioralBaseline{OwnerType: e.OwnerType, OwnerID: e.OwnerID})
	}
	s.resolveIntentOwnerNames(r.Context(), page)
	for i := range events {
		events[i].OwnerName = page[i].OwnerName
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "total": total})
}

func absFloat(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

func round2(f float64) float64 {
	return float64(int64(f*100+0.5)) / 100
}
