package server

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// upstreamServer is the API representation of an upstream inference server.
// The API key itself is never returned after creation — only whether one is
// set.
type upstreamServer struct {
	ID                    int64  `json:"id"`
	Name                  string `json:"name"`
	BaseURL               string `json:"base_url"`
	HasAPIKey             bool   `json:"has_api_key"`
	MaxConcurrentRequests int    `json:"max_concurrent_requests"`
	QueueBypass           bool   `json:"queue_bypass"`
	MaxQueueWaitSeconds   *int   `json:"max_queue_wait_seconds"`
	// RiskScore / RiskNotes / Quarantined are the v2 security fields (audit
	// driven): RiskScore is 0-100 or null when unscored; a quarantined
	// upstream rejects all proxied traffic with 503.
	RiskScore   *int      `json:"risk_score"`
	RiskNotes   *string   `json:"risk_notes"`
	Quarantined bool      `json:"quarantined"`
	CreatedAt   time.Time `json:"created_at"`
}

type upstreamCreateRequest struct {
	Name                  string `json:"name"`
	BaseURL               string `json:"base_url"`
	APIKey                string `json:"api_key"`
	MaxConcurrentRequests *int   `json:"max_concurrent_requests"`
	QueueBypass           *bool  `json:"queue_bypass"`
	MaxQueueWaitSeconds   *int   `json:"max_queue_wait_seconds"`
}

// upstreamPatchRequest uses pointers for PATCH semantics: a nil field is left
// unchanged, an empty api_key clears the stored key.
type upstreamPatchRequest struct {
	Name                  *string `json:"name"`
	BaseURL               *string `json:"base_url"`
	APIKey                *string `json:"api_key"`
	MaxConcurrentRequests *int    `json:"max_concurrent_requests"`
	QueueBypass           *bool   `json:"queue_bypass"`
	MaxQueueWaitSeconds   *int    `json:"max_queue_wait_seconds"`
	// RiskScore is 0-100; nil leaves it unchanged.
	RiskScore   *int    `json:"risk_score"`
	RiskNotes   *string `json:"risk_notes"`
	Quarantined *bool   `json:"quarantined"`
}

const upstreamColumns = `id, name, base_url, (api_key_encrypted IS NOT NULL),
	max_concurrent_requests, queue_bypass, max_queue_wait_seconds,
	risk_score, risk_notes, quarantined, created_at`

func (s *Server) listUpstreams(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+upstreamColumns+` FROM upstream_servers ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	upstreams, err := collectUpstreams(rows)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, upstreams)
}

func (s *Server) createUpstream(w http.ResponseWriter, r *http.Request) {
	var req upstreamCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if err := validateBaseURL(req.BaseURL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	var apiKeyEncrypted *string
	if req.APIKey != "" {
		enc, err := crypto.Encrypt(s.cfg.EncryptionKey, req.APIKey)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		apiKeyEncrypted = &enc
	}

	maxConcurrent := 0
	if req.MaxConcurrentRequests != nil {
		maxConcurrent = *req.MaxConcurrentRequests
	}
	queueBypass := false
	if req.QueueBypass != nil {
		queueBypass = *req.QueueBypass
	}

	var u upstreamServer
	err := s.pool.QueryRow(r.Context(),
		`INSERT INTO upstream_servers (name, base_url, api_key_encrypted, max_concurrent_requests, queue_bypass, max_queue_wait_seconds)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING `+upstreamColumns,
		name, req.BaseURL, apiKeyEncrypted, maxConcurrent, queueBypass, req.MaxQueueWaitSeconds,
	).Scan(&u.ID, &u.Name, &u.BaseURL, &u.HasAPIKey,
		&u.MaxConcurrentRequests, &u.QueueBypass, &u.MaxQueueWaitSeconds,
		&u.RiskScore, &u.RiskNotes, &u.Quarantined, &u.CreatedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, u)
}

func (s *Server) updateUpstream(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req upstreamPatchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == nil && req.BaseURL == nil && req.APIKey == nil &&
		req.MaxConcurrentRequests == nil && req.QueueBypass == nil && req.MaxQueueWaitSeconds == nil &&
		req.RiskScore == nil && req.RiskNotes == nil && req.Quarantined == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	if req.RiskScore != nil && (*req.RiskScore < 0 || *req.RiskScore > 100) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "risk_score must be between 0 and 100"})
		return
	}

	sets := []string{}
	args := []any{}
	add := func(column string, value any) {
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name must not be empty"})
			return
		}
		add("name", name)
	}
	if req.BaseURL != nil {
		if err := validateBaseURL(*req.BaseURL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		add("base_url", *req.BaseURL)
	}
	if req.APIKey != nil {
		if *req.APIKey == "" {
			add("api_key_encrypted", nil)
		} else {
			enc, err := crypto.Encrypt(s.cfg.EncryptionKey, *req.APIKey)
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
				return
			}
			add("api_key_encrypted", enc)
		}
	}
	if req.MaxConcurrentRequests != nil {
		add("max_concurrent_requests", *req.MaxConcurrentRequests)
	}
	if req.QueueBypass != nil {
		add("queue_bypass", *req.QueueBypass)
	}
	if req.MaxQueueWaitSeconds != nil {
		add("max_queue_wait_seconds", *req.MaxQueueWaitSeconds)
	}
	if req.RiskScore != nil {
		add("risk_score", *req.RiskScore)
	}
	if req.RiskNotes != nil {
		add("risk_notes", *req.RiskNotes)
	}
	if req.Quarantined != nil {
		add("quarantined", *req.Quarantined)
	}

	args = append(args, id)
	query := `UPDATE upstream_servers SET ` + strings.Join(sets, ", ") +
		fmt.Sprintf(` WHERE id = $%d RETURNING `, len(args)) + upstreamColumns

	var u upstreamServer
	err := s.pool.QueryRow(r.Context(), query, args...).Scan(
		&u.ID, &u.Name, &u.BaseURL, &u.HasAPIKey,
		&u.MaxConcurrentRequests, &u.QueueBypass, &u.MaxQueueWaitSeconds,
		&u.RiskScore, &u.RiskNotes, &u.Quarantined, &u.CreatedAt)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "upstream not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Refresh QoS dispatcher settings.
	if s.qos != nil {
		s.qos.refreshSettings(r.Context(), u.ID)
	}

	writeJSON(w, http.StatusOK, u)
}

func (s *Server) deleteUpstream(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// Virtual keys bound to this upstream are removed by ON DELETE CASCADE.
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM upstream_servers WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "upstream not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func collectUpstreams(rows pgx.Rows) ([]upstreamServer, error) {
	defer rows.Close()
	upstreams := []upstreamServer{}
	for rows.Next() {
		var u upstreamServer
		if err := rows.Scan(&u.ID, &u.Name, &u.BaseURL, &u.HasAPIKey,
			&u.MaxConcurrentRequests, &u.QueueBypass, &u.MaxQueueWaitSeconds,
			&u.RiskScore, &u.RiskNotes, &u.Quarantined, &u.CreatedAt); err != nil {
			return nil, err
		}
		upstreams = append(upstreams, u)
	}
	return upstreams, rows.Err()
}

// validateBaseURL requires an absolute http(s) URL.
func validateBaseURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("base_url must be an absolute http(s) URL")
	}
	return nil
}
