package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// ssoSettingsResponse is the admin API view of OIDC settings. The client
// secret is never returned.
type ssoSettingsResponse struct {
	TenantID    string `json:"tenant_id"`
	ClientID    string `json:"client_id"`
	HasSecret   bool   `json:"has_client_secret"`
	RedirectURL string `json:"redirect_url"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type ssoSettingsRequest struct {
	TenantID     string `json:"tenant_id"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"` // empty = keep existing
	RedirectURL  string `json:"redirect_url"`
}

// getSSOSettings returns the current OIDC settings (secret is never exposed).
func (s *Server) getSSOSettings(w http.ResponseWriter, r *http.Request) {
	var resp ssoSettingsResponse
	err := s.pool.QueryRow(r.Context(),
		`SELECT tenant_id, client_id, (client_secret <> ''), redirect_url, updated_at
		 FROM oidc_settings LIMIT 1`,
	).Scan(&resp.TenantID, &resp.ClientID, &resp.HasSecret, &resp.RedirectURL, &resp.UpdatedAt)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusOK, ssoSettingsResponse{})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// putSSOSettings upserts the OIDC settings (singleton row).
func (s *Server) putSSOSettings(w http.ResponseWriter, r *http.Request) {
	var req ssoSettingsRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.TenantID = strings.TrimSpace(req.TenantID)
	req.ClientID = strings.TrimSpace(req.ClientID)
	req.RedirectURL = strings.TrimSpace(req.RedirectURL)
	if req.TenantID == "" || req.ClientID == "" || req.RedirectURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tenant_id, client_id, and redirect_url are required"})
		return
	}

	// Upsert: insert or update the singleton row.
	var resp ssoSettingsResponse
	err := s.pool.QueryRow(r.Context(),
		`INSERT INTO oidc_settings (tenant_id, client_id, client_secret, redirect_url, updated_at)
		 VALUES ($1, $2, $3, $4, now())
		 ON CONFLICT ((true)) DO UPDATE SET
		   tenant_id = EXCLUDED.tenant_id,
		   client_id = EXCLUDED.client_id,
		   client_secret = CASE WHEN EXCLUDED.client_secret = '' THEN oidc_settings.client_secret ELSE EXCLUDED.client_secret END,
		   redirect_url = EXCLUDED.redirect_url,
		   updated_at = now()
		 RETURNING tenant_id, client_id, (client_secret <> ''), redirect_url, updated_at`,
		req.TenantID, req.ClientID, req.ClientSecret, req.RedirectURL,
	).Scan(&resp.TenantID, &resp.ClientID, &resp.HasSecret, &resp.RedirectURL, &resp.UpdatedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// groupMapping is the admin API view of an Entra group → team mapping.
type groupMapping struct {
	ID        int64     `json:"id"`
	GroupID   string    `json:"group_id"`
	TeamID    int64     `json:"team_id"`
	TeamName  string    `json:"team_name"`
	CreatedAt time.Time `json:"created_at"`
}

// listGroupMappings returns all group-to-team mappings.
func (s *Server) listGroupMappings(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT m.id, m.group_id, m.team_id, t.name, m.created_at
		 FROM team_group_mappings m
		 JOIN teams t ON t.id = m.team_id
		 ORDER BY m.id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	mappings := []groupMapping{}
	for rows.Next() {
		var m groupMapping
		if err := rows.Scan(&m.ID, &m.GroupID, &m.TeamID, &m.TeamName, &m.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		mappings = append(mappings, m)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, mappings)
}

type createGroupMappingRequest struct {
	GroupID string `json:"group_id"`
	TeamID  int64  `json:"team_id"`
}

// createGroupMapping creates an Entra group → team mapping.
func (s *Server) createGroupMapping(w http.ResponseWriter, r *http.Request) {
	var req createGroupMappingRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	req.GroupID = strings.TrimSpace(req.GroupID)
	if req.GroupID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "group_id is required"})
		return
	}
	// Verify the team exists.
	var teamName string
	err := s.pool.QueryRow(r.Context(), `SELECT name FROM teams WHERE id = $1`, req.TeamID).Scan(&teamName)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	var m groupMapping
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO team_group_mappings (group_id, team_id)
		 VALUES ($1, $2)
		 ON CONFLICT (group_id, team_id) DO UPDATE SET group_id = EXCLUDED.group_id
		 RETURNING id, created_at`,
		req.GroupID, req.TeamID,
	).Scan(&m.ID, &m.CreatedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	m.GroupID = req.GroupID
	m.TeamID = req.TeamID
	m.TeamName = teamName
	writeJSON(w, http.StatusCreated, m)
}

// deleteGroupMapping removes a group-to-team mapping.
func (s *Server) deleteGroupMapping(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM team_group_mappings WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "mapping not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
