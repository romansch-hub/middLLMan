package server

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// v2.5 E3 gated half (license `tier_management`): custom priority-tier
// definitions, reserved slots, and tier-change audit. Tier assignment itself
// is OSS (teams.go); this file is the enterprise management surface.
// docs/plan-v2.5-industry-parity.md, Milestone E + tier definitions.

// priorityTier is a custom priority-tier definition. The built-in tiers
// (critical/high/normal/low) live in code (teams.go priorityTiers) and are
// not stored here.
type priorityTier struct {
	ID            int64     `json:"id"`
	Name          string    `json:"name"`
	Multiplier    float64   `json:"multiplier"`
	ReservedSlots int       `json:"reserved_slots"`
	CreatedAt     time.Time `json:"created_at"`
}

// tierAuditEntry is one row of the tier-change audit log.
type tierAuditEntry struct {
	ID            int64     `json:"id"`
	TeamID        int64     `json:"team_id"`
	TeamName      string    `json:"team_name,omitempty"`
	OldMultiplier *float64  `json:"old_multiplier"`
	NewMultiplier float64   `json:"new_multiplier"`
	ChangedBy     *int64    `json:"changed_by"`
	ChangedByName string    `json:"changed_by_name,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// reservedShareForSlots computes the v2.5 E1 reserved share for a tier's
// reserved slots: reservedSlots / max_concurrent_requests, resolved against
// the upstreams serving the team's (non-revoked) keys. 0 when the team has
// no keys yet or the upstreams are unlimited — recomputed when keys are
// created (refreshTeamReservedShare).
func reservedShareForSlots(ctx context.Context, pool *pgxpool.Pool, teamID int64, reservedSlots int) (float64, error) {
	if reservedSlots <= 0 {
		return 0, nil
	}
	var maxConcurrent int64
	err := pool.QueryRow(ctx,
		`SELECT COALESCE(MIN(u.max_concurrent_requests), 0)
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 WHERE k.team_id = $1 AND k.revoked_at IS NULL AND u.max_concurrent_requests > 0`,
		teamID,
	).Scan(&maxConcurrent)
	if err != nil {
		return 0, err
	}
	if maxConcurrent <= 0 {
		return 0, nil
	}
	share := float64(reservedSlots) / float64(maxConcurrent)
	if share > 1 {
		share = 1
	}
	return share, nil
}

// refreshTeamReservedShare re-resolves the E1 reserved_share on a team's
// budget row from its assigned tier's reserved_slots, after the team's key
// set changed (createKey). No-op when the row carries no tier name, or the
// name is a built-in / no longer defined (built-ins have no reserved slots).
func refreshTeamReservedShare(ctx context.Context, pool *pgxpool.Pool, teamID int64) error {
	var tierName *string
	err := pool.QueryRow(ctx,
		`SELECT priority_tier FROM budgets WHERE owner_type = 'team' AND owner_id = $1`, teamID,
	).Scan(&tierName)
	if err == pgx.ErrNoRows || tierName == nil {
		return nil
	}
	if err != nil {
		return err
	}
	var reservedSlots int
	err = pool.QueryRow(ctx,
		`SELECT reserved_slots FROM priority_tiers WHERE name = $1`, *tierName,
	).Scan(&reservedSlots)
	if err == pgx.ErrNoRows {
		return nil // built-in tier or deleted definition: leave the row alone
	}
	if err != nil {
		return err
	}
	share, err := reservedShareForSlots(ctx, pool, teamID, reservedSlots)
	if err != nil {
		return err
	}
	_, err = pool.Exec(ctx,
		`UPDATE budgets SET reserved_share = $2 WHERE owner_type = 'team' AND owner_id = $1`,
		teamID, share)
	return err
}

// listPriorityTiers returns the custom tier definitions.
func (s *Server) listPriorityTiers(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, name, multiplier, reserved_slots, created_at
		 FROM priority_tiers ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	tiers := []priorityTier{}
	for rows.Next() {
		var t priorityTier
		if err := rows.Scan(&t.ID, &t.Name, &t.Multiplier, &t.ReservedSlots, &t.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		tiers = append(tiers, t)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, tiers)
}

type createTierRequest struct {
	Name          string   `json:"name"`
	Multiplier    *float64 `json:"multiplier"`
	ReservedSlots *int     `json:"reserved_slots"`
}

// validateTierName rejects empty and built-in-shadowing names.
func validateTierName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", false
	}
	if _, builtin := priorityTiers[name]; builtin {
		return "", false
	}
	return name, true
}

// createPriorityTier defines a custom tier.
func (s *Server) createPriorityTier(w http.ResponseWriter, r *http.Request) {
	var req createTierRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	name, ok := validateTierName(req.Name)
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required and must not collide with a built-in tier (critical, high, normal, low)"})
		return
	}
	multiplier := 1.0
	if req.Multiplier != nil {
		multiplier = *req.Multiplier
	}
	if multiplier <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiplier must be positive"})
		return
	}
	reservedSlots := 0
	if req.ReservedSlots != nil {
		reservedSlots = *req.ReservedSlots
	}
	if reservedSlots < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reserved_slots must be non-negative"})
		return
	}

	var t priorityTier
	err := s.pool.QueryRow(r.Context(),
		`INSERT INTO priority_tiers (name, multiplier, reserved_slots)
		 VALUES ($1, $2, $3) RETURNING id, name, multiplier, reserved_slots, created_at`,
		name, multiplier, reservedSlots,
	).Scan(&t.ID, &t.Name, &t.Multiplier, &t.ReservedSlots, &t.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a tier with this name already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, t)
}

type patchTierRequest struct {
	Name          *string  `json:"name"`
	Multiplier    *float64 `json:"multiplier"`
	ReservedSlots *int     `json:"reserved_slots"`
}

// updatePriorityTier patches a custom tier definition. The change applies to
// teams the next time the tier is assigned — multipliers are materialized on
// the team's budget row at assignment time.
func (s *Server) updatePriorityTier(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req patchTierRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.Name == nil && req.Multiplier == nil && req.ReservedSlots == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}
	if req.Multiplier != nil && *req.Multiplier <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "multiplier must be positive"})
		return
	}
	if req.ReservedSlots != nil && *req.ReservedSlots < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reserved_slots must be non-negative"})
		return
	}

	sets := []string{}
	args := []any{}
	add := func(column string, value any) {
		args = append(args, value)
		sets = append(sets, column+" = $"+strconv.Itoa(len(args)))
	}
	if req.Name != nil {
		name, ok := validateTierName(*req.Name)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required and must not collide with a built-in tier (critical, high, normal, low)"})
			return
		}
		add("name", name)
	}
	if req.Multiplier != nil {
		add("multiplier", *req.Multiplier)
	}
	if req.ReservedSlots != nil {
		add("reserved_slots", *req.ReservedSlots)
	}

	args = append(args, id)
	var t priorityTier
	err := s.pool.QueryRow(r.Context(),
		`UPDATE priority_tiers SET `+strings.Join(sets, ", ")+` WHERE id = $`+strconv.Itoa(len(args))+
			` RETURNING id, name, multiplier, reserved_slots, created_at`,
		args...,
	).Scan(&t.ID, &t.Name, &t.Multiplier, &t.ReservedSlots, &t.CreatedAt)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tier not found"})
		return
	}
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a tier with this name already exists"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, t)
}

// deletePriorityTier removes a custom tier definition. Tiers assigned to
// teams (budgets.priority_tier) cannot be deleted.
func (s *Server) deletePriorityTier(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var name string
	err := s.pool.QueryRow(r.Context(),
		`SELECT name FROM priority_tiers WHERE id = $1`, id,
	).Scan(&name)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tier not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var inUse int
	if err := s.pool.QueryRow(r.Context(),
		`SELECT COUNT(*) FROM budgets WHERE priority_tier = $1`, name,
	).Scan(&inUse); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if inUse > 0 {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "tier is assigned to " + strconv.Itoa(inUse) + " team(s); reassign them first"})
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM priority_tiers WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tier not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// listTierChangeAudit returns the tier-change audit log, optionally filtered
// by team.
func (s *Server) listTierChangeAudit(w http.ResponseWriter, r *http.Request) {
	query := `SELECT a.id, a.team_id, t.name, a.old_multiplier, a.new_multiplier,
	                 a.changed_by, ad.username, a.created_at
	          FROM tier_change_audit a
	          LEFT JOIN teams t ON t.id = a.team_id
	          LEFT JOIN admins ad ON ad.id = a.changed_by`
	args := []any{}
	if teamIDStr := r.URL.Query().Get("team_id"); teamIDStr != "" {
		teamID, err := strconv.ParseInt(teamIDStr, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid team_id"})
			return
		}
		query += ` WHERE a.team_id = $1`
		args = append(args, teamID)
	}
	query += ` ORDER BY a.id DESC LIMIT 200`

	rows, err := s.pool.Query(r.Context(), query, args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	entries := []tierAuditEntry{}
	for rows.Next() {
		var e tierAuditEntry
		var teamName, changedByName *string
		if err := rows.Scan(&e.ID, &e.TeamID, &teamName, &e.OldMultiplier, &e.NewMultiplier,
			&e.ChangedBy, &changedByName, &e.CreatedAt); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		if teamName != nil {
			e.TeamName = *teamName
		}
		if changedByName != nil {
			e.ChangedByName = *changedByName
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, entries)
}
