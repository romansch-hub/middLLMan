package server

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// team is the API representation of a team. Counts are included for the
// admin UI; key_count counts non-revoked keys.
type team struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	MemberCount int       `json:"member_count"`
	KeyCount    int       `json:"key_count"`
	RpmLimit    *int64    `json:"rpm_limit"`
	TpmLimit    *int64    `json:"tpm_limit"`
	CreatedAt   time.Time `json:"created_at"`
}

type teamRequest struct {
	Name string `json:"name"`
	RPM  *int64 `json:"rpm_limit"`
	TPM  *int64 `json:"tpm_limit"`
}

const teamColumns = `t.id, t.name,
	(SELECT COUNT(*) FROM users u WHERE u.team_id = t.id),
	(SELECT COUNT(*) FROM virtual_keys k WHERE k.team_id = t.id AND k.revoked_at IS NULL),
	t.rpm_limit, t.tpm_limit, t.created_at`

// validateRateLimits rejects negative rate limits (v2.5 B1); NULL = no limit.
func validateRateLimits(rpm, tpm *int64) bool {
	return (rpm == nil || *rpm >= 0) && (tpm == nil || *tpm >= 0)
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
		if err := rows.Scan(&t.ID, &t.Name, &t.MemberCount, &t.KeyCount, &t.RpmLimit, &t.TpmLimit, &t.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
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

	var id int64
	err := s.pool.QueryRow(r.Context(),
		`INSERT INTO teams (name, rpm_limit, tpm_limit) VALUES ($1, $2, $3) RETURNING id`,
		name, req.RPM, req.TPM,
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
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

	tag, err := s.pool.Exec(r.Context(),
		`UPDATE teams SET name = $1, rpm_limit = $2, tpm_limit = $3 WHERE id = $4`,
		name, req.RPM, req.TPM, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "team not found"})
		return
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
	).Scan(&t.ID, &t.Name, &t.MemberCount, &t.KeyCount, &t.RpmLimit, &t.TpmLimit, &t.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &t, nil
}
