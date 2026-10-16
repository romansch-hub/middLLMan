package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/auth"
)

const sessionCookie = "mllm_session"

// sessionTTL must match the expiry used when creating sessions.
const sessionTTL = 12 * time.Hour

type contextKey string

const adminUsernameKey contextKey = "adminUsername"

// dummyHash equalizes login timing when the username does not exist.
var dummyHash, _ = auth.HashPassword("middllman-dummy-password")

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) adminLogin(w http.ResponseWriter, r *http.Request) {
	var creds credentials
	if err := json.NewDecoder(r.Body).Decode(&creds); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return
	}

	var (
		id   int64
		hash string
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT id, password_hash FROM admins WHERE username = $1`, creds.Username,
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

	token, err := auth.CreateSession(r.Context(), s.pool, "admin", id, sessionTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	setSessionCookie(w, token, s.cfg.CookieSecure, sessionTTL)
	writeJSON(w, http.StatusOK, map[string]string{"username": creds.Username})
}

func (s *Server) adminLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		_ = auth.DeleteSession(r.Context(), s.pool, c.Value)
	}
	clearSessionCookie(w, s.cfg.CookieSecure)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) adminMe(w http.ResponseWriter, r *http.Request) {
	username, _ := r.Context().Value(adminUsernameKey).(string)
	role, _ := r.Context().Value(adminRoleKey).(string)
	writeJSON(w, http.StatusOK, map[string]any{"username": username, "role": role})
}

// requireAdmin authenticates the session cookie and loads the admin's
// username, ID, and role (v3 RBAC) into the request context.
func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		sess, err := auth.GetSession(r.Context(), s.pool, c.Value)
		if err != nil || sess.Subject != "admin" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		var username, role string
		err = s.pool.QueryRow(r.Context(),
			`SELECT username, role FROM admins WHERE id = $1`, sess.SubjectID,
		).Scan(&username, &role)
		if err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		ctx := context.WithValue(r.Context(), adminUsernameKey, username)
		ctx = context.WithValue(ctx, adminIDKey, sess.SubjectID)
		ctx = context.WithValue(ctx, adminRoleKey, role)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func setSessionCookie(w http.ResponseWriter, token string, secure bool, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   int(ttl.Seconds()),
	})
}

func clearSessionCookie(w http.ResponseWriter, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   secure,
		MaxAge:   -1,
	})
}
