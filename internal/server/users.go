package server

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/auth"
	"github.com/romansch-hub/middLLMan/internal/crypto"
)

const userSubjectKey contextKey = "userID"

// userCredentials is the login request body.
type userCredentials struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// userInfo is the /api/users/me response.
type userInfo struct {
	ID       int64   `json:"id"`
	Email    string  `json:"email"`
	TeamID   *int64  `json:"team_id"`
	TeamName *string `json:"team_name"`
}

// userKey is one of the logged-in user's virtual keys, decrypted for display.
type userKey struct {
	ID              int64     `json:"id"`
	Label           string    `json:"label"`
	Key             string    `json:"key"`
	UpstreamName    string    `json:"upstream_name"`
	UpstreamBaseURL string    `json:"upstream_base_url"`
	Scope           string    `json:"scope"` // "team" or "personal"
	CreatedAt       time.Time `json:"created_at"`
}

// userLogin authenticates an end user by email + password and sets a session
// cookie.
func (s *Server) userLogin(w http.ResponseWriter, r *http.Request) {
	var creds userCredentials
	if !decodeJSON(w, r, &creds) {
		return
	}
	email := strings.TrimSpace(strings.ToLower(creds.Email))
	if email == "" || creds.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "email and password are required"})
		return
	}

	var (
		id   int64
		hash string
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT id, password_hash FROM users WHERE email = $1`, email,
	).Scan(&id, &hash)
	if err == pgx.ErrNoRows {
		auth.VerifyPassword(creds.Password, dummyHash) // timing equalization
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !auth.VerifyPassword(creds.Password, hash) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid credentials"})
		return
	}

	token, err := auth.CreateSession(r.Context(), s.pool, "user", id, sessionTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	setSessionCookie(w, token, s.cfg.CookieSecure, sessionTTL)
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

// userLogout deletes the user's session.
func (s *Server) userLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = auth.DeleteSession(r.Context(), s.pool, c.Value)
	}
	clearSessionCookie(w, s.cfg.CookieSecure)
	w.WriteHeader(http.StatusNoContent)
}

// userMe returns the logged-in user's profile.
func (s *Server) userMe(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(userSubjectKey).(int64)
	var info userInfo
	err := s.pool.QueryRow(r.Context(),
		`SELECT u.id, u.email, u.team_id, t.name
		 FROM users u LEFT JOIN teams t ON t.id = u.team_id
		 WHERE u.id = $1`, userID,
	).Scan(&info.ID, &info.Email, &info.TeamID, &info.TeamName)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "user not found"})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

// myKeys returns the logged-in user's virtual keys: their team's shared keys
// plus any personal keys. Keys are decrypted for display.
func (s *Server) myKeys(w http.ResponseWriter, r *http.Request) {
	userID, _ := r.Context().Value(userSubjectKey).(int64)
	ctx := r.Context()

	// Resolve the user's team.
	var teamID *int64
	err := s.pool.QueryRow(ctx, `SELECT team_id FROM users WHERE id = $1`, userID).Scan(&teamID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Fetch keys: team-shared keys (if the user has a team) + personal keys.
	rows, err := s.pool.Query(ctx,
		`SELECT k.id, k.key_encrypted, k.label,
		        k.team_id IS NOT NULL AS is_team_key,
		        u.name, u.base_url, k.created_at
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 WHERE k.revoked_at IS NULL
		   AND ((k.team_id IS NOT NULL AND k.team_id = $1)
		        OR (k.user_id IS NOT NULL AND k.user_id = $2))
		 ORDER BY k.id`,
		teamID, userID,
	)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	keys := []userKey{}
	for rows.Next() {
		var (
			k         userKey
			encrypted string
			isTeamKey bool
		)
		if err := rows.Scan(&k.ID, &encrypted, &k.Label, &isTeamKey,
			&k.UpstreamName, &k.UpstreamBaseURL, &k.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		plaintext, err := crypto.Decrypt(s.cfg.EncryptionKey, encrypted)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		k.Key = plaintext
		if isTeamKey {
			k.Scope = "team"
		} else {
			k.Scope = "personal"
		}
		keys = append(keys, k)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// adminUser is the admin API view of a user.
type adminUser struct {
	ID        int64     `json:"id"`
	Email     string    `json:"email"`
	TeamID    *int64    `json:"team_id"`
	TeamName  *string   `json:"team_name"`
	KeyCount  int       `json:"key_count"`
	CreatedAt time.Time `json:"created_at"`
}

// listUsers returns all users with their team and personal key count. Used by
// the admin UI for personal keys and user budgets.
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT u.id, u.email, u.team_id, t.name,
		        (SELECT count(*) FROM virtual_keys k
		          WHERE k.user_id = u.id AND k.revoked_at IS NULL),
		        u.created_at
		 FROM users u LEFT JOIN teams t ON t.id = u.team_id
		 ORDER BY u.id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	users := []adminUser{}
	for rows.Next() {
		var u adminUser
		if err := rows.Scan(&u.ID, &u.Email, &u.TeamID, &u.TeamName, &u.KeyCount, &u.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, users)
}

// requireUser authenticates the session cookie and loads the user ID into the
// request context.
func (s *Server) requireUser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		sess, err := auth.GetSession(r.Context(), s.pool, c.Value)
		if err != nil || sess.Subject != "user" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		ctx := context.WithValue(r.Context(), userSubjectKey, sess.SubjectID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
