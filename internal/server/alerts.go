package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// v3 M7: alerting + SIEM streaming — docs/plan-v3-enterprise.md milestone 7.
// Gate: `alerts`.
//
//	GET    /api/admin/alert-channels           list channels (the URL is never returned)
//	POST   /api/admin/alert-channels           create (URL encrypted at rest, AES-GCM)
//	PATCH  /api/admin/alert-channels/:id       partial update (nil = unchanged)
//	DELETE /api/admin/alert-channels/:id       delete
//	POST   /api/admin/alert-channels/:id/test  synchronous test fire
//
// The forwarder worker (workers.go) polls audit_events + anomaly_events
// every 5s and POSTs matching events to enabled channels with 3 retries
// and exponential backoff; the payload is Slack-compatible.

// alertEventTypes is the set of event filters a channel can subscribe to.
// Audit verdicts map 1:1 (blocked/warned/masked); anomaly_events forward as
// "anomaly".
var alertEventTypes = map[string]bool{
	"blocked": true, "warned": true, "masked": true, "anomaly": true,
}

type alertChannel struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	HasURL      bool       `json:"has_url"`
	Events      []string   `json:"events"`
	Enabled     bool       `json:"enabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastFiredAt *time.Time `json:"last_fired_at"`
}

type alertChannelRequest struct {
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

// alertChannelPatch uses pointers for PATCH semantics: nil = unchanged.
type alertChannelPatch struct {
	Name    *string  `json:"name"`
	URL     *string  `json:"url"`
	Events  []string `json:"events"`
	Enabled *bool    `json:"enabled"`
}

func validateAlertURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return errors.New("url must be an absolute http(s) URL")
	}
	return nil
}

// validateAlertEvents checks a filter list; nil defaults to all event types.
func validateAlertEvents(events []string) ([]string, error) {
	if events == nil {
		out := make([]string, 0, len(alertEventTypes))
		for ev := range alertEventTypes {
			out = append(out, ev)
		}
		return out, nil
	}
	if len(events) == 0 {
		return nil, errors.New("events must list at least one event type")
	}
	for _, ev := range events {
		if !alertEventTypes[ev] {
			return nil, fmt.Errorf("unknown event type %q (want one of: blocked, warned, masked, anomaly)", ev)
		}
	}
	return events, nil
}

const alertChannelColumns = `id, name, (url_encrypted IS NOT NULL), events, enabled, created_at, last_fired_at`

func scanAlertChannel(row interface{ Scan(...any) error }) (alertChannel, error) {
	var c alertChannel
	err := row.Scan(&c.ID, &c.Name, &c.HasURL, &c.Events, &c.Enabled, &c.CreatedAt, &c.LastFiredAt)
	return c, err
}

// listAlertChannels serves GET /api/admin/alert-channels.
func (s *Server) listAlertChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+alertChannelColumns+` FROM alert_channels ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	channels := []alertChannel{}
	for rows.Next() {
		c, err := scanAlertChannel(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		channels = append(channels, c)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, channels)
}

// createAlertChannel serves POST /api/admin/alert-channels.
func (s *Server) createAlertChannel(w http.ResponseWriter, r *http.Request) {
	var req alertChannelRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if err := validateAlertURL(req.URL); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	events, err := validateAlertEvents(req.Events)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	urlEnc, err := crypto.Encrypt(s.cfg.EncryptionKey, strings.TrimSpace(req.URL))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var id int64
	if err := s.pool.QueryRow(r.Context(),
		`INSERT INTO alert_channels (name, url_encrypted, events, enabled)
		 VALUES ($1, $2, $3, $4) RETURNING id`,
		name, urlEnc, events, enabled,
	).Scan(&id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	c, err := s.loadAlertChannel(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, c)
}

// loadAlertChannel fetches one channel by id.
func (s *Server) loadAlertChannel(ctx context.Context, id int64) (alertChannel, error) {
	return scanAlertChannel(s.pool.QueryRow(ctx,
		`SELECT `+alertChannelColumns+` FROM alert_channels WHERE id = $1`, id))
}

// updateAlertChannel serves PATCH /api/admin/alert-channels/:id.
func (s *Server) updateAlertChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req alertChannelPatch
	if !decodeJSON(w, r, &req) {
		return
	}
	current, err := s.loadAlertChannel(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "channel not found"})
		return
	}
	name := current.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name must not be empty"})
			return
		}
	}
	var urlEnc string
	if req.URL != nil {
		if err := validateAlertURL(*req.URL); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		urlEnc, err = crypto.Encrypt(s.cfg.EncryptionKey, strings.TrimSpace(*req.URL))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	} else {
		// Unchanged: re-encrypt nothing, keep the stored ciphertext.
		if err := s.pool.QueryRow(r.Context(),
			`SELECT url_encrypted FROM alert_channels WHERE id = $1`, id).Scan(&urlEnc); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	events := current.Events
	if req.Events != nil {
		events, err = validateAlertEvents(req.Events)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	enabled := current.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	tag, err := s.pool.Exec(r.Context(),
		`UPDATE alert_channels SET name = $1, url_encrypted = $2, events = $3, enabled = $4 WHERE id = $5`,
		name, urlEnc, events, enabled, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "channel not found"})
		return
	}
	c, err := s.loadAlertChannel(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// deleteAlertChannel serves DELETE /api/admin/alert-channels/:id.
func (s *Server) deleteAlertChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM alert_channels WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "channel not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// testAlertChannel serves POST /api/admin/alert-channels/:id/test: one
// synchronous delivery attempt so the admin gets immediate feedback.
func (s *Server) testAlertChannel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	c, err := s.loadAlertChannel(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "channel not found"})
		return
	}
	var urlEnc string
	if err := s.pool.QueryRow(r.Context(),
		`SELECT url_encrypted FROM alert_channels WHERE id = $1`, id).Scan(&urlEnc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	url, err := crypto.Decrypt(s.cfg.EncryptionKey, urlEnc)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	body, _ := json.Marshal(map[string]any{
		"source":      "middllman",
		"event":       "test",
		"channel":     c.Name,
		"occurred_at": time.Now().UTC().Format(time.RFC3339),
		"payload":     map[string]any{"message": "test alert from middLLMan"},
		"text":        "middLLMan test alert for channel " + c.Name,
	})
	status, err := deliverAlert(r.Context(), url, body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"delivered": false, "error": err.Error()})
		return
	}
	if status >= 200 && status < 300 {
		_, _ = s.pool.Exec(context.Background(),
			`UPDATE alert_channels SET last_fired_at = now() WHERE id = $1`, id)
		writeJSON(w, http.StatusOK, map[string]any{"delivered": true, "status": status})
		return
	}
	writeJSON(w, http.StatusBadGateway, map[string]any{"delivered": false, "status": status})
}
