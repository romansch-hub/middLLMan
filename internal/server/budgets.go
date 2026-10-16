package server

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// listBudgets returns all budgets with consumption stats.
func (s *Server) listBudgets(w http.ResponseWriter, r *http.Request) {
	reservationsEnabled := s.loadLicenseStatus().HasFeature("qos_reservations")
	rows, err := s.pool.Query(r.Context(),
		`SELECT b.id, b.owner_type, b.owner_id, b.tokens_limit, b.period,
		        b.hard_cap_tokens, b.priority_multiplier, b.shadow,
		        b.reserved_share, b.priority_tier, b.created_at,
		        t.name, u.email, k.label
		 FROM budgets b
		 LEFT JOIN teams t ON b.owner_type = 'team' AND t.id = b.owner_id
		 LEFT JOIN users u ON b.owner_type = 'user' AND u.id = b.owner_id
		 LEFT JOIN virtual_keys k ON b.owner_type = 'key' AND k.id = b.owner_id
		 ORDER BY b.owner_type, b.owner_id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	budgets := []budget{}
	for rows.Next() {
		var b budget
		var teamName, userEmail, keyLabel *string
		if err := rows.Scan(&b.ID, &b.OwnerType, &b.OwnerID, &b.TokensLimit, &b.Period,
			&b.HardCapTokens, &b.PriorityMultiplier, &b.Shadow,
			&b.ReservedShare, &b.PriorityTier, &b.CreatedAt,
			&teamName, &userEmail, &keyLabel); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		if teamName != nil {
			b.OwnerName = *teamName
		} else if userEmail != nil {
			b.OwnerName = *userEmail
		} else if keyLabel != nil {
			b.OwnerName = *keyLabel
		}

		// Add consumption stats.
		consumed, _ := getConsumption(r.Context(), s.pool, b.OwnerType, b.OwnerID, b.Period)
		b.Consumed = consumed
		if b.TokensLimit > 0 {
			b.UsageRatio = float64(consumed) / float64(b.TokensLimit)
		}
		b.CurrentWeight = computeOwnerWeight(r.Context(), s.pool, 0, b.OwnerType, b.OwnerID, 0, reservationsEnabled)
		budgets = append(budgets, b)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, budgets)
}

type createBudgetRequest struct {
	OwnerType string `json:"owner_type"` // "team", "user", or "key" (v2.5 B3)
	OwnerID   int64  `json:"owner_id"`
	// TokensLimit = 0 means "unlimited": no consumption limit — the row
	// exists to carry the priority tier (v2.5 E3).
	TokensLimit        int64    `json:"tokens_limit"`
	Period             string   `json:"period"` // "monthly" or "daily"
	HardCapTokens      *int64   `json:"hard_cap_tokens"`
	PriorityMultiplier *float64 `json:"priority_multiplier"`
	// ReservedShare is the v2.5 E1 reserved minimum share (license
	// `qos_reservations`): an additive floor term in the fair-share weight.
	ReservedShare *float64 `json:"reserved_share"`
	// Shadow is the v2.5 D1 shadow flag: would-be rejections are logged,
	// the request is allowed.
	Shadow bool `json:"shadow"`
}

// createBudget creates or replaces a budget for an owner.
func (s *Server) createBudget(w http.ResponseWriter, r *http.Request) {
	var req createBudgetRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if req.OwnerType != "team" && req.OwnerType != "user" && req.OwnerType != "key" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner_type must be 'team', 'user', or 'key'"})
		return
	}
	if req.TokensLimit < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "tokens_limit must be non-negative (0 = unlimited)"})
		return
	}
	if req.Period != "monthly" && req.Period != "daily" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period must be 'monthly' or 'daily'"})
		return
	}

	multiplier := 1.0
	if req.PriorityMultiplier != nil {
		multiplier = *req.PriorityMultiplier
		if multiplier <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "priority_multiplier must be positive"})
			return
		}
	}

	// v2.5 E1: a reserved minimum share is an enterprise feature.
	reservedShare := 0.0
	if req.ReservedShare != nil {
		if !s.loadLicenseStatus().HasFeature("qos_reservations") {
			writeJSON(w, http.StatusPaymentRequired, map[string]string{
				"error":   "reserved shares require an enterprise license",
				"feature": "qos_reservations",
			})
			return
		}
		if *req.ReservedShare < 0 || *req.ReservedShare > 1 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "reserved_share must be between 0 and 1"})
			return
		}
		reservedShare = *req.ReservedShare
	}

	// Verify owner exists.
	table := "teams"
	switch req.OwnerType {
	case "user":
		table = "users"
	case "key":
		table = "virtual_keys"
	}
	var exists bool
	err := s.pool.QueryRow(r.Context(),
		`SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id = $1)`, req.OwnerID,
	).Scan(&exists)
	if err != nil || !exists {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner not found"})
		return
	}

	var b budget
	err = s.pool.QueryRow(r.Context(),
		`INSERT INTO budgets (owner_type, owner_id, tokens_limit, period, hard_cap_tokens, priority_multiplier, reserved_share, shadow)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 ON CONFLICT (owner_type, owner_id) DO UPDATE SET
		   tokens_limit = EXCLUDED.tokens_limit,
		   period = EXCLUDED.period,
		   hard_cap_tokens = EXCLUDED.hard_cap_tokens,
		   priority_multiplier = EXCLUDED.priority_multiplier,
		   reserved_share = EXCLUDED.reserved_share,
		   shadow = EXCLUDED.shadow,
		   priority_tier = NULL
		 RETURNING id, owner_type, owner_id, tokens_limit, period, hard_cap_tokens,
		           priority_multiplier, shadow, reserved_share, priority_tier, created_at`,
		req.OwnerType, req.OwnerID, req.TokensLimit, req.Period, req.HardCapTokens, multiplier, reservedShare, req.Shadow,
	).Scan(&b.ID, &b.OwnerType, &b.OwnerID, &b.TokensLimit, &b.Period,
		&b.HardCapTokens, &b.PriorityMultiplier, &b.Shadow, &b.ReservedShare, &b.PriorityTier, &b.CreatedAt)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Add consumption stats.
	consumed, _ := getConsumption(r.Context(), s.pool, b.OwnerType, b.OwnerID, b.Period)
	b.Consumed = consumed
	if b.TokensLimit > 0 {
		b.UsageRatio = float64(consumed) / float64(b.TokensLimit)
	}
	b.CurrentWeight = computeOwnerWeight(r.Context(), s.pool, 0, b.OwnerType, b.OwnerID, 0,
		s.loadLicenseStatus().HasFeature("qos_reservations"))

	writeJSON(w, http.StatusCreated, b)
}

// deleteBudget removes a budget.
func (s *Server) deleteBudget(w http.ResponseWriter, r *http.Request) {
	ownerType := r.URL.Query().Get("owner_type")
	ownerIDStr := r.URL.Query().Get("owner_id")
	if ownerType == "" || ownerIDStr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "owner_type and owner_id query params are required"})
		return
	}
	ownerID, err := strconv.ParseInt(ownerIDStr, 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid owner_id"})
		return
	}

	tag, err := s.pool.Exec(r.Context(),
		`DELETE FROM budgets WHERE owner_type = $1 AND owner_id = $2`, ownerType, ownerID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "budget not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// usageStats returns consumption events/aggregates.
func (s *Server) usageStats(w http.ResponseWriter, r *http.Request) {
	ownerType := r.URL.Query().Get("owner_type")
	ownerIDStr := r.URL.Query().Get("owner_id")
	fromStr := r.URL.Query().Get("from")
	toStr := r.URL.Query().Get("to")

	// Default: last 30 days.
	from := time.Now().AddDate(0, 0, -30)
	to := time.Now()
	if fromStr != "" {
		if t, err := time.Parse("2006-01-02", fromStr); err == nil {
			from = t
		}
	}
	if toStr != "" {
		if t, err := time.Parse("2006-01-02", toStr); err == nil {
			to = t.Add(24*time.Hour - time.Second)
		}
	}

	query := `SELECT id, virtual_key_id, owner_type, owner_id, upstream_server_id,
	                 prompt_tokens, completion_tokens, estimated, created_at, model
	          FROM usage_events WHERE created_at >= $1 AND created_at <= $2`
	args := []any{from, to}
	if ownerType != "" && ownerIDStr != "" {
		ownerID, err := strconv.ParseInt(ownerIDStr, 10, 64)
		if err == nil {
			query += ` AND owner_type = $3 AND owner_id = $4`
			args = append(args, ownerType, ownerID)
		}
	}
	query += ` ORDER BY created_at DESC LIMIT 500`

	rows, err := s.pool.Query(r.Context(), query, args...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	type event struct {
		ID               int64     `json:"id"`
		VirtualKeyID     *int64    `json:"virtual_key_id"` // NULL for red-team (test) rows
		OwnerType        string    `json:"owner_type"`
		OwnerID          int64     `json:"owner_id"`
		UpstreamServerID int64     `json:"upstream_server_id"`
		PromptTokens     int64     `json:"prompt_tokens"`
		CompletionTokens int64     `json:"completion_tokens"`
		TotalTokens      int64     `json:"total_tokens"`
		Estimated        bool      `json:"estimated"`
		Model            *string   `json:"model,omitempty"`
		CreatedAt        time.Time `json:"created_at"`
	}
	events := []event{}
	for rows.Next() {
		var e event
		if err := rows.Scan(&e.ID, &e.VirtualKeyID, &e.OwnerType, &e.OwnerID,
			&e.UpstreamServerID, &e.PromptTokens, &e.CompletionTokens, &e.Estimated, &e.CreatedAt, &e.Model); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		e.TotalTokens = e.PromptTokens + e.CompletionTokens
		events = append(events, e)
	}
	writeJSON(w, http.StatusOK, events)
}

// qosDashboard returns live QoS status.
func (s *Server) qosDashboard(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, name, max_concurrent_requests, queue_bypass, max_queue_wait_seconds
		 FROM upstream_servers ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	status := qosStatus{Upstreams: []upstreamQoSStatus{}}
	for rows.Next() {
		var u upstreamQoSStatus
		if err := rows.Scan(&u.UpstreamID, &u.Name, &u.MaxConcurrent, &u.QueueBypass, &u.MaxQueueWaitSecs); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		if s.qos != nil {
			if d, err := s.qos.getDispatcher(r.Context(), u.UpstreamID); err == nil {
				u.QueueDepth = d.queueDepth()
				u.InFlight = d.inFlightCount()
				u.Owners = d.ownerSnapshot()
			}
		}
		status.Upstreams = append(status.Upstreams, u)
	}
	s.resolveOwnerNames(r.Context(), status.Upstreams)
	writeJSON(w, http.StatusOK, status)
}

// resolveOwnerNames fills in OwnerName for the per-owner QoS queue entries.
func (s *Server) resolveOwnerNames(ctx context.Context, upstreams []upstreamQoSStatus) {
	teamIDs := map[int64]struct{}{}
	userIDs := map[int64]struct{}{}
	for _, u := range upstreams {
		for _, o := range u.Owners {
			switch o.OwnerType {
			case "team":
				teamIDs[o.OwnerID] = struct{}{}
			case "user":
				userIDs[o.OwnerID] = struct{}{}
			}
		}
	}

	teamNames := map[int64]string{}
	if len(teamIDs) > 0 {
		ids := make([]int64, 0, len(teamIDs))
		for id := range teamIDs {
			ids = append(ids, id)
		}
		if rows, err := s.pool.Query(ctx, `SELECT id, name FROM teams WHERE id = ANY($1)`, ids); err == nil {
			for rows.Next() {
				var id int64
				var name string
				if err := rows.Scan(&id, &name); err == nil {
					teamNames[id] = name
				}
			}
			rows.Close()
		}
	}
	userNames := map[int64]string{}
	if len(userIDs) > 0 {
		ids := make([]int64, 0, len(userIDs))
		for id := range userIDs {
			ids = append(ids, id)
		}
		if rows, err := s.pool.Query(ctx, `SELECT id, email FROM users WHERE id = ANY($1)`, ids); err == nil {
			for rows.Next() {
				var id int64
				var email string
				if err := rows.Scan(&id, &email); err == nil {
					userNames[id] = email
				}
			}
			rows.Close()
		}
	}

	for i := range upstreams {
		for j := range upstreams[i].Owners {
			o := &upstreams[i].Owners[j]
			switch o.OwnerType {
			case "team":
				o.OwnerName = teamNames[o.OwnerID]
			case "user":
				o.OwnerName = userNames[o.OwnerID]
			}
		}
	}
}

var _ = pgx.ErrNoRows
