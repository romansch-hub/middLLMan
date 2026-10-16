package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// v2.5 E2 (license `upstream_budgets`): platform-side spend budgets — how
// many tokens the platform may spend on one upstream server (optionally per
// model), distinct from per-tenant budgets. docs/plan-v2.5-industry-parity.md,
// Milestone E2 (Agent Router QuotaPolicy analog; QoS rec 10).

// upstreamBudget is the API representation of an upstream-spend budget.
type upstreamBudget struct {
	ID               int64  `json:"id"`
	UpstreamServerID int64  `json:"upstream_server_id"`
	UpstreamName     string `json:"upstream_name,omitempty"`
	// Model is NULL for an all-models budget on the upstream.
	Model       *string   `json:"model"`
	TokensLimit int64     `json:"tokens_limit"`
	Period      string    `json:"period"`
	CreatedAt   time.Time `json:"created_at"`
	Consumed    int64     `json:"consumed,omitempty"`
	UsageRatio  float64   `json:"usage_ratio,omitempty"`
}

// getUpstreamConsumption returns the tokens spent on an upstream in the
// current period — the whole upstream, or one model when model is non-nil.
func getUpstreamConsumption(ctx context.Context, pool *pgxpool.Pool, upstreamID int64, model *string, period string) (int64, error) {
	start := periodStart(period, time.Now())
	var total int64
	var err error
	if model != nil {
		err = pool.QueryRow(ctx,
			`SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)
			 FROM usage_events
			 WHERE upstream_server_id = $1 AND model = $2 AND created_at >= $3`,
			upstreamID, *model, start,
		).Scan(&total)
	} else {
		err = pool.QueryRow(ctx,
			`SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)
			 FROM usage_events
			 WHERE upstream_server_id = $1 AND created_at >= $2`,
			upstreamID, start,
		).Scan(&total)
	}
	return total, err
}

// checkUpstreamBudget returns a hardCapRejection when the platform has
// spent its budget on the upstream (or on the model, when a per-model row
// exists — the most specific row wins), or nil when within limits. The
// rejection reuses the standard 429 header set; upstream budgets have no
// shadow flag (platform spend is a hard control).
func checkUpstreamBudget(ctx context.Context, pool *pgxpool.Pool, upstreamID int64, model string) (*hardCapRejection, error) {
	var (
		limit         int64
		period        string
		modelSpecific bool
	)
	err := pool.QueryRow(ctx,
		`SELECT tokens_limit, period, model IS NOT NULL
		 FROM upstream_budgets
		 WHERE upstream_server_id = $1 AND (model IS NULL OR model = $2)
		 ORDER BY (model IS NULL) ASC, id ASC
		 LIMIT 1`,
		upstreamID, model,
	).Scan(&limit, &period, &modelSpecific)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var modelPtr *string
	if modelSpecific {
		modelPtr = &model
	}
	consumed, err := getUpstreamConsumption(ctx, pool, upstreamID, modelPtr, period)
	if err != nil {
		return nil, err
	}
	if consumed < limit {
		return nil, nil
	}
	now := time.Now()
	reset := periodReset(period, now)
	return &hardCapRejection{
		Limit:         limit,
		Remaining:     0,
		ResetUnix:     reset.Unix(),
		RetryAfterSec: int(reset.Sub(now).Seconds()),
	}, nil
}

// listUpstreamBudgets returns all upstream-spend budgets with consumption.
func (s *Server) listUpstreamBudgets(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT ub.id, ub.upstream_server_id, u.name, ub.model,
		        ub.tokens_limit, ub.period, ub.created_at
		 FROM upstream_budgets ub
		 JOIN upstream_servers u ON u.id = ub.upstream_server_id
		 ORDER BY ub.upstream_server_id, (ub.model IS NULL) DESC, ub.model`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	budgets := []upstreamBudget{}
	for rows.Next() {
		var b upstreamBudget
		if err := rows.Scan(&b.ID, &b.UpstreamServerID, &b.UpstreamName, &b.Model,
			&b.TokensLimit, &b.Period, &b.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		consumed, _ := getUpstreamConsumption(r.Context(), s.pool, b.UpstreamServerID, b.Model, b.Period)
		b.Consumed = consumed
		b.UsageRatio = float64(consumed) / float64(b.TokensLimit)
		budgets = append(budgets, b)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, budgets)
}

type createUpstreamBudgetRequest struct {
	UpstreamServerID int64   `json:"upstream_server_id"`
	Model            *string `json:"model"` // nil = all models on the upstream
	TokensLimit      int64   `json:"tokens_limit"`
	Period           string  `json:"period"` // "monthly" or "daily"
}

// createUpstreamBudget creates or replaces an upstream-spend budget. One
// all-models row per upstream plus one row per (upstream, model) — enforced
// by the partial unique indexes in migration 000008.
func (s *Server) createUpstreamBudget(w http.ResponseWriter, r *http.Request) {
	var req createUpstreamBudgetRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.TokensLimit <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tokens_limit must be positive"})
		return
	}
	if req.Period != "monthly" && req.Period != "daily" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period must be 'monthly' or 'daily'"})
		return
	}
	var model any
	if req.Model != nil {
		m := strings.TrimSpace(*req.Model)
		if m == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "model must not be empty"})
			return
		}
		model = m
	}

	// Verify the upstream exists.
	var exists bool
	err := s.pool.QueryRow(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM upstream_servers WHERE id = $1)`, req.UpstreamServerID,
	).Scan(&exists)
	if err != nil || !exists {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upstream server not found"})
		return
	}

	// The partial unique indexes need matching conflict targets (a plain
	// UNIQUE treats NULLs as distinct, so the all-models and per-model rows
	// upsert through different targets).
	var query string
	var args []any
	if model == nil {
		query = `INSERT INTO upstream_budgets (upstream_server_id, model, tokens_limit, period)
		         VALUES ($1, NULL, $2, $3)
		         ON CONFLICT (upstream_server_id) WHERE model IS NULL DO UPDATE SET
		           tokens_limit = EXCLUDED.tokens_limit,
		           period = EXCLUDED.period
		         RETURNING id, upstream_server_id, model, tokens_limit, period, created_at`
		args = []any{req.UpstreamServerID, req.TokensLimit, req.Period}
	} else {
		query = `INSERT INTO upstream_budgets (upstream_server_id, model, tokens_limit, period)
		         VALUES ($1, $2, $3, $4)
		         ON CONFLICT (upstream_server_id, model) WHERE model IS NOT NULL DO UPDATE SET
		           tokens_limit = EXCLUDED.tokens_limit,
		           period = EXCLUDED.period
		         RETURNING id, upstream_server_id, model, tokens_limit, period, created_at`
		args = []any{req.UpstreamServerID, model, req.TokensLimit, req.Period}
	}
	var b upstreamBudget
	var name string
	err = s.pool.QueryRow(r.Context(),
		`WITH ub AS (`+query+`)
		 SELECT ub.id, ub.upstream_server_id, u.name, ub.model, ub.tokens_limit, ub.period, ub.created_at
		 FROM ub JOIN upstream_servers u ON u.id = ub.upstream_server_id`,
		args...,
	).Scan(&b.ID, &b.UpstreamServerID, &name, &b.Model, &b.TokensLimit, &b.Period, &b.CreatedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	b.UpstreamName = name

	consumed, _ := getUpstreamConsumption(r.Context(), s.pool, b.UpstreamServerID, b.Model, b.Period)
	b.Consumed = consumed
	b.UsageRatio = float64(consumed) / float64(b.TokensLimit)

	writeJSON(w, http.StatusCreated, b)
}

// deleteUpstreamBudget removes an upstream-spend budget.
func (s *Server) deleteUpstreamBudget(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM upstream_budgets WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "upstream budget not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
