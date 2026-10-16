package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// team is the API representation of a team. Counts are included for the
// admin UI; key_count counts non-revoked keys.
type team struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	MemberCount int    `json:"member_count"`
	KeyCount    int    `json:"key_count"`
	RpmLimit    *int64 `json:"rpm_limit"`
	TpmLimit    *int64 `json:"tpm_limit"`
	// MaxParallelRequests is the v2.5 B2 concurrency cap shared by the
	// team's keys; NULL = no cap.
	MaxParallelRequests *int64 `json:"max_parallel_requests"`
	// RateLimitShadow is the v2.5 D1 shadow flag for the team's rate limits.
	RateLimitShadow bool `json:"rate_limit_shadow"`
	// PriorityMultiplier is the team's fair-share tier (v2.5 E3), read from
	// the team's budget row; PriorityTier is its built-in name ("" = custom
	// multiplier set via the Budgets page).
	PriorityMultiplier float64 `json:"priority_multiplier"`
	PriorityTier       string  `json:"priority_tier"`
	// ModelAllowlist is the v2 model allowlist shared by the team's keys:
	// NULL (JSON null) = all models allowed.
	ModelAllowlist []string  `json:"model_allowlist"`
	CreatedAt      time.Time `json:"created_at"`
}

type teamRequest struct {
	Name        string `json:"name"`
	RPM         *int64 `json:"rpm_limit"`
	TPM         *int64 `json:"tpm_limit"`
	MaxParallel *int64 `json:"max_parallel_requests"`
	// RateLimitShadow is the v2.5 D1 shadow flag.
	RateLimitShadow bool `json:"rate_limit_shadow"`
	// PriorityTier is the v2.5 E3 built-in tier (critical/high/normal/low);
	// empty = leave the tier unchanged.
	PriorityTier string `json:"priority_tier"`
	// ModelAllowlist is the v2 model allowlist; nil/empty = all models.
	ModelAllowlist *[]string `json:"model_allowlist"`
}

const teamColumns = `t.id, t.name,
	(SELECT COUNT(*) FROM users u WHERE u.team_id = t.id),
	(SELECT COUNT(*) FROM virtual_keys k WHERE k.team_id = t.id AND k.revoked_at IS NULL),
	t.rpm_limit, t.tpm_limit, t.max_parallel_requests, t.rate_limit_shadow,
	COALESCE((SELECT b.priority_multiplier FROM budgets b
	          WHERE b.owner_type = 'team' AND b.owner_id = t.id), 1.0),
	t.model_allowlist, t.created_at`

// validateRateLimits rejects negative rate limits (v2.5 B1); NULL = no limit.
func validateRateLimits(rpm, tpm *int64) bool {
	return (rpm == nil || *rpm >= 0) && (tpm == nil || *tpm >= 0)
}

// errInvalidTier is returned when a team request names an unknown priority tier.
var errInvalidTier = errors.New("priority_tier must be one of: critical, high, normal, low")

// priorityTiers maps the built-in priority tier names to their
// priority_multiplier values (v2.5 E3). The tier is stored as
// priority_multiplier on the team's budget row — the column already exists,
// so no schema change is needed. tokens_limit = 0 means "unlimited": the row
// exists only to carry the tier.
var priorityTiers = map[string]float64{
	"critical": 10.0,
	"high":     2.0,
	"normal":   1.0,
	"low":      0.5,
}

// tierForMultiplier reverse-maps a multiplier to its built-in tier name;
// custom multipliers map to "".
func tierForMultiplier(m float64) string {
	for name, v := range priorityTiers {
		if v == m {
			return name
		}
	}
	return ""
}

// resolveTeamTier validates an optional tier name and returns its multiplier.
// tierSet is false when no tier was provided (leave the existing tier alone).
func resolveTeamTier(tier string) (mult float64, tierSet bool, err error) {
	tier = strings.TrimSpace(tier)
	if tier == "" {
		return 0, false, nil
	}
	mult, ok := priorityTiers[tier]
	if !ok {
		return 0, false, errInvalidTier
	}
	return mult, true, nil
}

// applyTeamTier upserts the team's budget row so it carries the tier's
// priority_multiplier (v2.5 E3). tokens_limit = 0 = unlimited: the row
// exists only to carry the tier, and computeOwnerWeight applies the
// multiplier to full priority.
func applyTeamTier(ctx context.Context, pool *pgxpool.Pool, teamID int64, multiplier float64) error {
	_, err := pool.Exec(ctx,
		`INSERT INTO budgets (owner_type, owner_id, tokens_limit, period, priority_multiplier)
		 VALUES ('team', $1, 0, 'monthly', $2)
		 ON CONFLICT (owner_type, owner_id) DO UPDATE SET priority_multiplier = EXCLUDED.priority_multiplier`,
		teamID, multiplier)
	return err
}

func (s *Server) listTeams(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+teamColumns+` FROM teams t ORDER BY t.id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	teams := []team{}
	for rows.Next() {
		var t team
		if err := rows.Scan(&t.ID, &t.Name, &t.MemberCount, &t.KeyCount,
			&t.RpmLimit, &t.TpmLimit, &t.MaxParallelRequests, &t.RateLimitShadow,
			&t.PriorityMultiplier, &t.ModelAllowlist, &t.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		t.PriorityTier = tierForMultiplier(t.PriorityMultiplier)
		teams = append(teams, t)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, teams)
}

func (s *Server) createTeam(w http.ResponseWriter, r *http.Request) {
	var req teamRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if !validateRateLimits(req.RPM, req.TPM) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate limits must be non-negative"})
		return
	}
	if req.MaxParallel != nil && *req.MaxParallel < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_parallel_requests must be non-negative"})
		return
	}
	tierMult, tierSet, err := resolveTeamTier(req.PriorityTier)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var id int64
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO teams (name, rpm_limit, tpm_limit, max_parallel_requests, rate_limit_shadow, model_allowlist)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
		name, req.RPM, req.TPM, req.MaxParallel, req.RateLimitShadow,
		normalizeAllowlist(req.ModelAllowlist),
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	// v2.5 E3: a tier assignment writes priority_multiplier on the team's
	// budget row.
	if tierSet {
		if err := applyTeamTier(r.Context(), s.pool, id, tierMult); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	t, err := s.getTeam(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

func (s *Server) updateTeam(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req teamRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if !validateRateLimits(req.RPM, req.TPM) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate limits must be non-negative"})
		return
	}
	if req.MaxParallel != nil && *req.MaxParallel < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_parallel_requests must be non-negative"})
		return
	}
	tierMult, tierSet, err := resolveTeamTier(req.PriorityTier)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	tag, err := s.pool.Exec(r.Context(),
		`UPDATE teams SET name = $1, rpm_limit = $2, tpm_limit = $3,
		                  max_parallel_requests = $4, rate_limit_shadow = $5,
		                  model_allowlist = $6
		 WHERE id = $7`,
		name, req.RPM, req.TPM, req.MaxParallel, req.RateLimitShadow,
		normalizeAllowlist(req.ModelAllowlist), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	// v2.5 E3: a tier assignment writes priority_multiplier on the team's
	// budget row (leaving tokens_limit and any hard cap untouched).
	if tierSet {
		if err := applyTeamTier(r.Context(), s.pool, id, tierMult); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	t, err := s.getTeam(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, t)
}

func (s *Server) deleteTeam(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// Members keep their accounts (team_id is set to NULL); the team's
	// virtual keys are removed by ON DELETE CASCADE.
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM teams WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getTeam loads one team with its member and key counts.
func (s *Server) getTeam(ctx context.Context, id int64) (*team, error) {
	var t team
	err := s.pool.QueryRow(ctx,
		`SELECT `+teamColumns+` FROM teams t WHERE t.id = $1`, id,
	).Scan(&t.ID, &t.Name, &t.MemberCount, &t.KeyCount,
		&t.RpmLimit, &t.TpmLimit, &t.MaxParallelRequests, &t.RateLimitShadow,
		&t.PriorityMultiplier, &t.ModelAllowlist, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	t.PriorityTier = tierForMultiplier(t.PriorityMultiplier)
	return &t, nil
}
