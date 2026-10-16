package server

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/romansch-hub/middLLMan/internal/auth"
)

// v3 M1: admin roles (RBAC) — docs/plan-v3-enterprise.md milestone 1.
//
// Roles are ordered: viewer < operator < admin. viewer is read-only;
// operator adds keys/teams/invitations/budgets/guardrails management,
// NL policies/behavioral specs, and alert channels; admin is everything
// else (upstreams, SSO, red-team runs, admin management, compliance report
// generation, platform QoS config).

const (
	roleViewer   = "viewer"
	roleOperator = "operator"
	roleAdmin    = "admin"
)

func roleRank(role string) int {
	switch role {
	case roleViewer:
		return 1
	case roleOperator:
		return 2
	case roleAdmin:
		return 3
	}
	return 0
}

const adminIDKey contextKey = "adminID"
const adminRoleKey contextKey = "adminRole"

// requireRole authenticates like requireAdmin and additionally requires the
// admin's role to be at least minRole. It must wrap requireAdmin (reads the
// role requireAdmin loads into the context).
func (s *Server) requireRole(minRole string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role, _ := r.Context().Value(adminRoleKey).(string)
		if roleRank(role) < roleRank(minRole) {
			writeJSON(w, http.StatusForbidden, map[string]string{
				"error": "this action requires the " + minRole + " role",
				"role":  role,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// requireAdminRole gates admin-management endpoints: enterprise feature
// `admin_roles` plus the admin role.
func (s *Server) requireAdminRole(next http.Handler) http.Handler {
	return s.requireRole(roleAdmin, s.requireFeature("admin_roles", next))
}

// ── Admin management API ─────────────────────────────────────────────

type adminAccount struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"`
	Role      string    `json:"role"`
	CreatedAt time.Time `json:"created_at"`
}

type adminCreateRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
}

type adminPatchRequest struct {
	Role *string `json:"role"`
}

type adminPasswordRequest struct {
	Password string `json:"password"`
}

func scanAdmin(row interface{ Scan(...any) error }) (adminAccount, error) {
	var a adminAccount
	err := row.Scan(&a.ID, &a.Username, &a.Role, &a.CreatedAt)
	return a, err
}

func (s *Server) listAdmins(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, username, role, created_at FROM admins ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	admins := []adminAccount{}
	for rows.Next() {
		a, err := scanAdmin(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		admins = append(admins, a)
	}
	writeJSON(w, http.StatusOK, admins)
}

func (s *Server) createAdmin(w http.ResponseWriter, r *http.Request) {
	var req adminCreateRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "username and password are required"})
		return
	}
	role := req.Role
	if role == "" {
		role = roleViewer
	}
	if roleRank(role) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be one of: viewer, operator, admin"})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	a, err := scanAdmin(s.pool.QueryRow(r.Context(),
		`INSERT INTO admins (username, password_hash, role) VALUES ($1, $2, $3)
		 RETURNING id, username, role, created_at`, username, hash, role))
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "an admin with this username already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, a)
}

func (s *Server) updateAdmin(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req adminPatchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Role == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	if roleRank(*req.Role) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "role must be one of: viewer, operator, admin"})
		return
	}
	// An admin cannot change their own role (lockout prevention).
	if selfID, _ := r.Context().Value(adminIDKey).(int64); selfID == id {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "you cannot change your own role"})
		return
	}
	tag, err := s.pool.Exec(r.Context(), `UPDATE admins SET role = $1 WHERE id = $2`, *req.Role, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin not found"})
		return
	}
	a, err := scanAdmin(s.pool.QueryRow(r.Context(),
		`SELECT id, username, role, created_at FROM admins WHERE id = $1`, id))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, a)
}

func (s *Server) setAdminPassword(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req adminPasswordRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Password == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "password is required"})
		return
	}
	hash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	tag, err := s.pool.Exec(r.Context(), `UPDATE admins SET password_hash = $1 WHERE id = $2`, hash, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin not found"})
		return
	}
	// Invalidate the target's sessions so the new password takes effect.
	_, _ = s.pool.Exec(r.Context(), `DELETE FROM sessions WHERE subject = 'admin' AND subject_id = $1`, id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) deleteAdmin(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	if selfID, _ := r.Context().Value(adminIDKey).(int64); selfID == id {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "you cannot delete your own account"})
		return
	}
	var n int
	if err := s.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM admins`).Scan(&n); err == nil && n <= 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "cannot delete the last admin account"})
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM admins WHERE id = $1`, id)
	if err != nil {
		if isForeignKeyViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "admin is referenced by other records"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "admin not found"})
		return
	}
	_, _ = s.pool.Exec(r.Context(), `DELETE FROM sessions WHERE subject = 'admin' AND subject_id = $1`, id)
	w.WriteHeader(http.StatusNoContent)
}

// isForeignKeyViolation reports Postgres FK violations (23503).
func isForeignKeyViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}
