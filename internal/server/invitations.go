package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/auth"
)

// defaultInviteTTL is the default invitation lifetime.
const defaultInviteTTL = 7 * 24 * time.Hour

// invitation is the admin API representation of an invitation. The invite URL
// (with the raw token) is only present in the create response.
type invitation struct {
	ID        int64      `json:"id"`
	Email     *string    `json:"email"`
	TeamID    *int64     `json:"team_id"`
	TeamName  *string    `json:"team_name"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at"`
	CreatedAt time.Time  `json:"created_at"`
	// InviteURL holds the full path with the raw token; populated only on
	// creation.
	InviteURL string `json:"invite_url,omitempty"`
}

type createInvitationRequest struct {
	Email         string `json:"email"`
	TeamID        *int64 `json:"team_id"`
	ExpiresInDays *int   `json:"expires_in_days"`
}

type redeemRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type invitationInfo struct {
	Email     *string   `json:"email"`
	TeamName  *string   `json:"team_name"`
	ExpiresAt time.Time `json:"expires_at"`
}

const invitationColumns = `i.id, i.email, i.team_id, t.name, i.expires_at, i.used_at, i.created_at`

const invitationJoins = `FROM invitations i LEFT JOIN teams t ON t.id = i.team_id`

// listInvitations returns all invitations with their team names.
func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+invitationColumns+` `+invitationJoins+` ORDER BY i.id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	invitations := []invitation{}
	for rows.Next() {
		var inv invitation
		if err := rows.Scan(&inv.ID, &inv.Email, &inv.TeamID, &inv.TeamName,
			&inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		invitations = append(invitations, inv)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, invitations)
}

// createInvitation generates a single-use invitation link. The raw token is
// returned only once, in the invite_url field.
func (s *Server) createInvitation(w http.ResponseWriter, r *http.Request) {
	var req createInvitationRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	email := strings.TrimSpace(strings.ToLower(req.Email))
	if email != "" {
		if !strings.Contains(email, "@") {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email must be a valid email address"})
			return
		}
	}
	if req.TeamID != nil {
		var name string
		err := s.pool.QueryRow(r.Context(), `SELECT name FROM teams WHERE id = $1`, *req.TeamID).Scan(&name)
		if err == pgx.ErrNoRows {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "team not found"})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}

	ttl := defaultInviteTTL
	if req.ExpiresInDays != nil {
		if *req.ExpiresInDays < 1 || *req.ExpiresInDays > 365 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "expires_in_days must be between 1 and 365"})
			return
		}
		ttl = time.Duration(*req.ExpiresInDays) * 24 * time.Hour
	}

	token, err := generateInviteToken()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	tokenHash := hashToken(token)
	expiresAt := time.Now().Add(ttl)

	var id int64
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO invitations (token_hash, email, team_id, expires_at)
		 VALUES ($1, $2, $3, $4) RETURNING id`,
		tokenHash, nullableString(email), req.TeamID, expiresAt,
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	inv, err := s.getInvitation(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	inv.InviteURL = "/invite/" + token
	writeJSON(w, http.StatusCreated, inv)
}

// deleteInvitation removes an unused invitation. Used invitations are kept
// for audit purposes and cannot be deleted.
func (s *Server) deleteInvitation(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(),
		`DELETE FROM invitations WHERE id = $1 AND used_at IS NULL`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invitation not found or already used"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// getInvitation loads one invitation with its team name.
func (s *Server) getInvitation(ctx context.Context, id int64) (invitation, error) {
	var inv invitation
	err := s.pool.QueryRow(ctx,
		`SELECT `+invitationColumns+` `+invitationJoins+` WHERE i.id = $1`, id,
	).Scan(&inv.ID, &inv.Email, &inv.TeamID, &inv.TeamName,
		&inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt)
	return inv, err
}

// getInvitationInfo validates a raw token and returns the invitation context
// (email, team name, expiry) without exposing whether it was used.
func (s *Server) getInvitationInfo(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
		return
	}
	inv, err := s.lookupInvitation(r.Context(), token)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invitation not found or expired"})
		return
	}
	writeJSON(w, http.StatusOK, invitationInfo{
		Email:     inv.Email,
		TeamName:  inv.TeamName,
		ExpiresAt: inv.ExpiresAt,
	})
}

// redeemInvitation sets the invited user's password, creates their account,
// logs them in, and marks the invitation as used. The redeem happens in a
// single transaction so a concurrent double-redeem cannot create two users.
func (s *Server) redeemInvitation(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	if token == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "token is required"})
		return
	}
	var req redeemRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	password := req.Password
	if len(password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password must be at least 8 characters"})
		return
	}
	email := strings.TrimSpace(strings.ToLower(req.Email))

	ctx := r.Context()

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer tx.Rollback(ctx)

	// Lock the invitation row to serialize concurrent redeems.
	var inv struct {
		ID        int64
		Email     *string
		TeamID    *int64
		ExpiresAt time.Time
		UsedAt    *time.Time
	}
	err = tx.QueryRow(ctx,
		`SELECT id, email, team_id, expires_at, used_at FROM invitations
		 WHERE token_hash = $1 FOR UPDATE`, hashToken(token),
	).Scan(&inv.ID, &inv.Email, &inv.TeamID, &inv.ExpiresAt, &inv.UsedAt)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "invitation not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if inv.UsedAt != nil {
		writeJSON(w, http.StatusGone, map[string]string{"error": "invitation already used"})
		return
	}
	if time.Now().After(inv.ExpiresAt) {
		writeJSON(w, http.StatusGone, map[string]string{"error": "invitation expired"})
		return
	}

	// Determine the email: the invitation's email wins; otherwise the user
	// must provide one.
	finalEmail := email
	if inv.Email != nil && *inv.Email != "" {
		finalEmail = *inv.Email
	}
	if finalEmail == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email is required"})
		return
	}
	if !strings.Contains(finalEmail, "@") {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email must be a valid email address"})
		return
	}

	// Check if a user with this email already exists (e.g. re-invited).
	var existingUserID int64
	err = tx.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, finalEmail).Scan(&existingUserID)
	if err != nil && err != pgx.ErrNoRows {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	var userID int64
	if err == pgx.ErrNoRows {
		// Create the user.
		hash, err := auth.HashPassword(password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		err = tx.QueryRow(ctx,
			`INSERT INTO users (email, password_hash, team_id) VALUES ($1, $2, $3) RETURNING id`,
			finalEmail, hash, inv.TeamID,
		).Scan(&userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	} else {
		// User exists: update password and team membership.
		userID = existingUserID
		hash, err := auth.HashPassword(password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		_, err = tx.Exec(ctx,
			`UPDATE users SET password_hash = $1, team_id = COALESCE($2, team_id) WHERE id = $3`,
			hash, inv.TeamID, userID)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}

	// Mark invitation as used.
	if _, err := tx.Exec(ctx,
		`UPDATE invitations SET used_at = now() WHERE id = $1`, inv.ID,
	); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Create a session inside the transaction.
	sessionToken, err := createSessionTx(ctx, tx, "user", userID, sessionTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	if err := tx.Commit(ctx); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	setSessionCookie(w, sessionToken, s.cfg.CookieSecure, sessionTTL)
	writeJSON(w, http.StatusOK, map[string]string{"email": finalEmail})
}

// lookupInvitation resolves a raw token to its invitation, checking expiry
// and single-use status.
func (s *Server) lookupInvitation(ctx context.Context, token string) (*invitation, error) {
	var inv invitation
	err := s.pool.QueryRow(ctx,
		`SELECT `+invitationColumns+` `+invitationJoins+` WHERE i.token_hash = $1`,
		hashToken(token),
	).Scan(&inv.ID, &inv.Email, &inv.TeamID, &inv.TeamName,
		&inv.ExpiresAt, &inv.UsedAt, &inv.CreatedAt)
	if err != nil {
		return nil, err
	}
	if inv.UsedAt != nil {
		return nil, errors.New("invitation already used")
	}
	if time.Now().After(inv.ExpiresAt) {
		return nil, errors.New("invitation expired")
	}
	return &inv, nil
}

// generateInviteToken creates a 32-byte random token, base64url-encoded.
func generateInviteToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// hashToken returns the hex-encoded SHA-256 of a raw token, for storage and
// lookup.
func hashToken(token string) string {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		// Fall back to hashing the raw string bytes.
		sum := sha256.Sum256([]byte(token))
		return hex.EncodeToString(sum[:])
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// nullableString returns nil for an empty string, otherwise a pointer to it.
func nullableString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// createSessionTx creates a session within an existing transaction and
// returns the bearer token.
func createSessionTx(ctx context.Context, tx pgx.Tx, subject string, subjectID int64, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256(raw)
	_, err := tx.Exec(ctx,
		`INSERT INTO sessions (token_hash, subject, subject_id, expires_at) VALUES ($1, $2, $3, $4)`,
		hex.EncodeToString(sum[:]), subject, subjectID, time.Now().Add(ttl),
	)
	if err != nil {
		return "", err
	}
	return token, nil
}
