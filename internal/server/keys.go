package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// virtualKey is the admin API representation of a virtual key. The plaintext
// key is only present in the create response (field Key).
type virtualKey struct {
	ID               int64   `json:"id"`
	Label            string  `json:"label"`
	TeamID           *int64  `json:"team_id"`
	TeamName         *string `json:"team_name"`
	UserID           *int64  `json:"user_id"`
	UserEmail        *string `json:"user_email"`
	UpstreamServerID int64   `json:"upstream_server_id"`
	UpstreamName     string  `json:"upstream_name"`
	RpmLimit         *int64  `json:"rpm_limit"`
	TpmLimit         *int64  `json:"tpm_limit"`
	// MaxParallelRequests is the v2.5 B2 concurrency cap (LiteLLM
	// max_parallel_requests analog); NULL = no cap.
	MaxParallelRequests *int64 `json:"max_parallel_requests"`
	// RateLimitShadow is the v2.5 D1 shadow flag: would-be rate-limit
	// rejections are logged, the request is allowed.
	RateLimitShadow bool `json:"rate_limit_shadow"`
	// ModelAllowlist is the v2 model allowlist: NULL (JSON null) = all
	// models allowed.
	ModelAllowlist []string   `json:"model_allowlist"`
	CreatedAt      time.Time  `json:"created_at"`
	RevokedAt      *time.Time `json:"revoked_at"`
	// Key holds the plaintext key; populated only on creation.
	Key string `json:"key,omitempty"`
}

type createKeyRequest struct {
	Label            string `json:"label"`
	TeamID           *int64 `json:"team_id"`
	UserID           *int64 `json:"user_id"`
	UpstreamServerID int64  `json:"upstream_server_id"`
	RPM              *int64 `json:"rpm_limit"`
	TPM              *int64 `json:"tpm_limit"`
	MaxParallel      *int64 `json:"max_parallel_requests"`
	RateLimitShadow  bool   `json:"rate_limit_shadow"`
	// ModelAllowlist is the v2 model allowlist; nil/empty = all models.
	ModelAllowlist *[]string `json:"model_allowlist"`
}

// updateKeyRequest uses pointers for PATCH semantics: nil = unchanged,
// an empty model_allowlist clears the list (back to all models).
type updateKeyRequest struct {
	Label           *string   `json:"label"`
	RPM             *int64    `json:"rpm_limit"`
	TPM             *int64    `json:"tpm_limit"`
	MaxParallel     *int64    `json:"max_parallel_requests"`
	RateLimitShadow *bool     `json:"rate_limit_shadow"`
	ModelAllowlist  *[]string `json:"model_allowlist"`
}

const keyColumns = `k.id, k.label, k.team_id, t.name, k.user_id, usr.email,
	k.upstream_server_id, u.name, k.rpm_limit, k.tpm_limit,
	k.max_parallel_requests, k.rate_limit_shadow, k.model_allowlist,
	k.created_at, k.revoked_at`

const keyJoins = `FROM virtual_keys k
	LEFT JOIN teams t ON t.id = k.team_id
	LEFT JOIN users usr ON usr.id = k.user_id
	JOIN upstream_servers u ON u.id = k.upstream_server_id`

// listKeys returns all virtual keys with their team and upstream names.
func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+keyColumns+` `+keyJoins+` ORDER BY k.id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	keys := []virtualKey{}
	for rows.Next() {
		var k virtualKey
		if err := rows.Scan(&k.ID, &k.Label, &k.TeamID, &k.TeamName,
			&k.UserID, &k.UserEmail, &k.UpstreamServerID, &k.UpstreamName,
			&k.RpmLimit, &k.TpmLimit, &k.MaxParallelRequests, &k.RateLimitShadow,
			&k.ModelAllowlist, &k.CreatedAt, &k.RevokedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// createKey generates a new virtual key for a team (OSS) or a user (enterprise)
// and returns it with the plaintext key — shown only once.
func (s *Server) createKey(w http.ResponseWriter, r *http.Request) {
	var req createKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label is required"})
		return
	}

	// Exactly one of team_id / user_id must be set.
	if (req.TeamID == nil) == (req.UserID == nil) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "exactly one of team_id or user_id is required"})
		return
	}

	// Rate limits (v2.5 B1) and concurrency cap (B2): optional,
	// non-negative; NULL = no limit.
	if (req.RPM != nil && *req.RPM < 0) || (req.TPM != nil && *req.TPM < 0) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate limits must be non-negative"})
		return
	}
	if req.MaxParallel != nil && *req.MaxParallel < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_parallel_requests must be non-negative"})
		return
	}

	// Personal (user-specific) keys are an enterprise feature.
	if req.UserID != nil {
		st := s.loadLicenseStatus()
		if !st.HasFeature("personal_keys") {
			writeJSON(w, http.StatusPaymentRequired, map[string]string{
				"error":   "personal keys require an enterprise license",
				"feature": "personal_keys",
			})
			return
		}
	}

	var err error
	if req.TeamID != nil {
		// Verify the team exists.
		var teamName string
		err = s.pool.QueryRow(r.Context(), `SELECT name FROM teams WHERE id = $1`, *req.TeamID).Scan(&teamName)
		if err == pgx.ErrNoRows {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team not found"})
			return
		}
	} else {
		// Verify the user exists.
		var userEmail string
		err = s.pool.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, *req.UserID).Scan(&userEmail)
		if err == pgx.ErrNoRows {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "user not found"})
			return
		}
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Verify the upstream exists.
	var upstreamName string
	err = s.pool.QueryRow(r.Context(), `SELECT name FROM upstream_servers WHERE id = $1`, req.UpstreamServerID).Scan(&upstreamName)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "upstream server not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	plaintext, err := generateVirtualKey()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	encrypted, err := crypto.Encrypt(s.cfg.EncryptionKey, plaintext)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	keyHash := hashKey(plaintext)

	var id int64
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO virtual_keys (key_encrypted, key_hash, label, upstream_server_id, team_id, user_id, rpm_limit, tpm_limit, max_parallel_requests, rate_limit_shadow, model_allowlist)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id`,
		encrypted, keyHash, label, req.UpstreamServerID, req.TeamID, req.UserID, req.RPM, req.TPM,
		req.MaxParallel, req.RateLimitShadow, normalizeAllowlist(req.ModelAllowlist),
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// v2.5 E3: a new key changes the upstream concurrency set the team's
	// tier reserved slots resolve against — re-resolve the reserved share on
	// the team's budget row. Fail-soft: the key is already created.
	if req.TeamID != nil {
		if err := refreshTeamReservedShare(r.Context(), s.pool, *req.TeamID); err != nil {
			log.Printf("qos: refresh team reserved share for team %d: %v", *req.TeamID, err)
		}
	}

	k, err := s.getKey(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	k.Key = plaintext
	writeJSON(w, http.StatusCreated, k)
}

// revokeKey marks a virtual key as revoked. Revoked keys stop working
// immediately at the proxy.
func (s *Server) revokeKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(),
		`UPDATE virtual_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "key not found or already revoked"})
		return
	}
	k, err := s.getKey(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, k)
}

// updateKey patches a virtual key (v2: model_allowlist; v2.5 fields also
// editable). Nil fields are left unchanged; an empty model_allowlist clears
// the list.
func (s *Server) updateKey(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req updateKeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Label == nil && req.RPM == nil && req.TPM == nil &&
		req.MaxParallel == nil && req.RateLimitShadow == nil && req.ModelAllowlist == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	if req.RPM != nil && *req.RPM < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate limits must be non-negative"})
		return
	}
	if req.TPM != nil && *req.TPM < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "rate limits must be non-negative"})
		return
	}
	if req.MaxParallel != nil && *req.MaxParallel < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max_parallel_requests must be non-negative"})
		return
	}

	sets := []string{}
	args := []any{}
	add := func(column string, value any) {
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if req.Label != nil {
		label := strings.TrimSpace(*req.Label)
		if label == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "label must not be empty"})
			return
		}
		add("label", label)
	}
	if req.RPM != nil {
		add("rpm_limit", *req.RPM)
	}
	if req.TPM != nil {
		add("tpm_limit", *req.TPM)
	}
	if req.MaxParallel != nil {
		add("max_parallel_requests", *req.MaxParallel)
	}
	if req.RateLimitShadow != nil {
		add("rate_limit_shadow", *req.RateLimitShadow)
	}
	if req.ModelAllowlist != nil {
		add("model_allowlist", normalizeAllowlist(req.ModelAllowlist))
	}

	args = append(args, id)
	query := `UPDATE virtual_keys SET ` + strings.Join(sets, ", ") + fmt.Sprintf(` WHERE id = $%d`, len(args))
	tag, err := s.pool.Exec(r.Context(), query, args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "key not found"})
		return
	}
	k, err := s.getKey(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, k)
}

// getKey loads one virtual key with its team/user and upstream names.
func (s *Server) getKey(ctx context.Context, id int64) (*virtualKey, error) {
	var k virtualKey
	err := s.pool.QueryRow(ctx,
		`SELECT `+keyColumns+` `+keyJoins+` WHERE k.id = $1`, id,
	).Scan(&k.ID, &k.Label, &k.TeamID, &k.TeamName,
		&k.UserID, &k.UserEmail, &k.UpstreamServerID, &k.UpstreamName,
		&k.RpmLimit, &k.TpmLimit, &k.MaxParallelRequests, &k.RateLimitShadow,
		&k.ModelAllowlist, &k.CreatedAt, &k.RevokedAt)
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// generateVirtualKey creates a new random virtual key in the format
// mllm_<43 base64url chars> (32 random bytes).
func generateVirtualKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "mllm_" + base64.RawURLEncoding.EncodeToString(raw), nil
}

// hashKey returns the SHA-256 hex digest of a plaintext virtual key, used for
// proxy lookup (same pattern as session token_hash).
func hashKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
