package server

import (
	"context"
	"net/http"
	"time"
)

// v3 M2: AI inventory & usage intelligence — docs/plan-v3-enterprise.md
// milestone 2. Read-only admin endpoints gated behind the `inventory`
// license feature; every admin role may read.
//
//	GET /api/admin/inventory        assets + per-model/per-owner usage, last-seen
//	GET /api/admin/inventory/shadow allowlist violations, blocked attempts,
//	                                first-seen (newly introduced) models

type inventoryUpstream struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	BaseURL     string     `json:"base_url"`
	Quarantined bool       `json:"quarantined"`
	RiskScore   *int       `json:"risk_score"`
	KeyCount    int        `json:"key_count"` // active (non-revoked) keys
	Requests    int64      `json:"requests"`
	TotalTokens int64      `json:"total_tokens"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
}

type inventoryOwnerUsage struct {
	OwnerType   string `json:"owner_type"`
	OwnerID     int64  `json:"owner_id"`
	OwnerName   string `json:"owner_name"`
	Requests    int64  `json:"requests"`
	TotalTokens int64  `json:"total_tokens"`
}

type inventoryModel struct {
	Model         string                `json:"model"`
	UpstreamIDs   []int64               `json:"upstream_ids"`
	UpstreamNames []string              `json:"upstream_names"`
	Requests      int64                 `json:"requests"`
	TotalTokens   int64                 `json:"total_tokens"`
	Owners        []inventoryOwnerUsage `json:"owners"`
	FirstSeen     time.Time             `json:"first_seen"`
	LastSeen      time.Time             `json:"last_seen"`
}

type inventoryOwner struct {
	OwnerType   string     `json:"owner_type"`
	OwnerID     int64      `json:"owner_id"`
	OwnerName   string     `json:"owner_name"`
	Models      []string   `json:"models"`
	Requests    int64      `json:"requests"`
	TotalTokens int64      `json:"total_tokens"`
	LastSeen    *time.Time `json:"last_seen,omitempty"`
}

type inventoryTotals struct {
	Upstreams   int   `json:"upstreams"`
	Teams       int   `json:"teams"`
	Users       int   `json:"users"`
	ActiveKeys  int   `json:"active_keys"`
	RevokedKeys int   `json:"revoked_keys"`
	Requests    int64 `json:"requests"`
	TotalTokens int64 `json:"total_tokens"`
}

type inventoryResponse struct {
	Upstreams []inventoryUpstream `json:"upstreams"`
	Models    []inventoryModel    `json:"models"`
	Owners    []inventoryOwner    `json:"owners"`
	Totals    inventoryTotals     `json:"totals"`
}

// inventoryOverview serves GET /api/admin/inventory.
func (s *Server) inventoryOverview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp := inventoryResponse{
		Upstreams: []inventoryUpstream{},
		Models:    []inventoryModel{},
		Owners:    []inventoryOwner{},
	}

	// Upstreams with per-upstream key counts and usage aggregates.
	upUsage := map[int64]struct {
		requests int64
		tokens   int64
		lastSeen *time.Time
	}{}
	rows, err := s.pool.Query(ctx,
		`SELECT upstream_server_id, COUNT(*), COALESCE(SUM(prompt_tokens + completion_tokens), 0), MAX(created_at)
		 FROM usage_events GROUP BY upstream_server_id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var id int64
		var u struct {
			requests int64
			tokens   int64
			lastSeen *time.Time
		}
		if err := rows.Scan(&id, &u.requests, &u.tokens, &u.lastSeen); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		upUsage[id] = u
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	upKeys := map[int64]int{}
	rows, err = s.pool.Query(ctx,
		`SELECT upstream_server_id, COUNT(*) FILTER (WHERE revoked_at IS NULL)
		 FROM virtual_keys GROUP BY upstream_server_id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var id, n int64
		if err := rows.Scan(&id, &n); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		upKeys[id] = int(n)
	}
	rows.Close()

	rows, err = s.pool.Query(ctx,
		`SELECT id, name, base_url, quarantined, risk_score FROM upstream_servers ORDER BY id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var u inventoryUpstream
		if err := rows.Scan(&u.ID, &u.Name, &u.BaseURL, &u.Quarantined, &u.RiskScore); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		u.KeyCount = upKeys[u.ID]
		if agg, ok := upUsage[u.ID]; ok {
			u.Requests, u.TotalTokens, u.LastSeen = agg.requests, agg.tokens, agg.lastSeen
		}
		resp.Upstreams = append(resp.Upstreams, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Per-model aggregates, per-model owners, per-model upstreams.
	type modelAgg struct {
		requests  int64
		tokens    int64
		firstSeen time.Time
		lastSeen  time.Time
	}
	modelAggs := map[string]*modelAgg{}
	rows, err = s.pool.Query(ctx,
		`SELECT model, COUNT(*), COALESCE(SUM(prompt_tokens + completion_tokens), 0), MIN(created_at), MAX(created_at)
		 FROM usage_events WHERE model IS NOT NULL
		 GROUP BY model ORDER BY COUNT(*) DESC, model`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var name string
		agg := &modelAgg{}
		if err := rows.Scan(&name, &agg.requests, &agg.tokens, &agg.firstSeen, &agg.lastSeen); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		modelAggs[name] = agg
	}
	rows.Close()

	modelOwners := map[string][]inventoryOwnerUsage{}
	rows, err = s.pool.Query(ctx,
		`SELECT model, owner_type, owner_id, COUNT(*), COALESCE(SUM(prompt_tokens + completion_tokens), 0)
		 FROM usage_events WHERE model IS NOT NULL
		 GROUP BY model, owner_type, owner_id ORDER BY model, COUNT(*) DESC`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var name string
		var o inventoryOwnerUsage
		if err := rows.Scan(&name, &o.OwnerType, &o.OwnerID, &o.Requests, &o.TotalTokens); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		modelOwners[name] = append(modelOwners[name], o)
	}
	rows.Close()

	modelUpstreams := map[string][]int64{}
	rows, err = s.pool.Query(ctx,
		`SELECT DISTINCT model, upstream_server_id FROM usage_events WHERE model IS NOT NULL ORDER BY model`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var name string
		var upID int64
		if err := rows.Scan(&name, &upID); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		modelUpstreams[name] = append(modelUpstreams[name], upID)
	}
	rows.Close()

	upNames := s.upstreamNames(ctx, modelUpstreams)
	for name, agg := range modelAggs {
		m := inventoryModel{
			Model:       name,
			Requests:    agg.requests,
			TotalTokens: agg.tokens,
			Owners:      modelOwners[name],
			FirstSeen:   agg.firstSeen,
			LastSeen:    agg.lastSeen,
		}
		if m.Owners == nil {
			m.Owners = []inventoryOwnerUsage{}
		}
		for _, upID := range modelUpstreams[name] {
			m.UpstreamIDs = append(m.UpstreamIDs, upID)
			m.UpstreamNames = append(m.UpstreamNames, upNames[upID])
		}
		resp.Models = append(resp.Models, m)
	}

	// Per-owner aggregates and the models each owner touched.
	type ownerAgg struct {
		requests int64
		tokens   int64
		lastSeen *time.Time
	}
	ownerAggs := map[ownerKey]*ownerAgg{}
	rows, err = s.pool.Query(ctx,
		`SELECT owner_type, owner_id, COUNT(*), COALESCE(SUM(prompt_tokens + completion_tokens), 0), MAX(created_at)
		 FROM usage_events GROUP BY owner_type, owner_id ORDER BY COUNT(*) DESC`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var k ownerKey
		agg := &ownerAgg{}
		if err := rows.Scan(&k.typ, &k.id, &agg.requests, &agg.tokens, &agg.lastSeen); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		ownerAggs[k] = agg
	}
	rows.Close()

	ownerModels := map[ownerKey][]string{}
	rows, err = s.pool.Query(ctx,
		`SELECT DISTINCT owner_type, owner_id, model FROM usage_events WHERE model IS NOT NULL ORDER BY owner_type, owner_id, model`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var k ownerKey
		var model string
		if err := rows.Scan(&k.typ, &k.id, &model); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		ownerModels[k] = append(ownerModels[k], model)
	}
	rows.Close()

	ownerKeys := make([]ownerKey, 0, len(ownerAggs))
	for k := range ownerAggs {
		ownerKeys = append(ownerKeys, k)
	}
	names := s.ownerNames(ctx, ownerKeys)
	for k, agg := range ownerAggs {
		resp.Owners = append(resp.Owners, inventoryOwner{
			OwnerType:   k.typ,
			OwnerID:     k.id,
			OwnerName:   names[k],
			Models:      ownerModels[k],
			Requests:    agg.requests,
			TotalTokens: agg.tokens,
			LastSeen:    agg.lastSeen,
		})
	}
	// Fill in resolved names on the per-model owner rows too.
	ownerNameList := make([]ownerKey, 0, len(modelOwners))
	for _, owners := range modelOwners {
		for _, o := range owners {
			ownerNameList = append(ownerNameList, ownerKey{o.OwnerType, o.OwnerID})
		}
	}
	modelOwnerNames := s.ownerNames(ctx, ownerNameList)
	for i := range resp.Models {
		for j := range resp.Models[i].Owners {
			o := &resp.Models[i].Owners[j]
			o.OwnerName = modelOwnerNames[ownerKey{o.OwnerType, o.OwnerID}]
		}
	}

	// Totals.
	var activeKeys, revokedKeys int64
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*) FILTER (WHERE revoked_at IS NULL), COUNT(*) FILTER (WHERE revoked_at IS NOT NULL) FROM virtual_keys`,
	).Scan(&activeKeys, &revokedKeys); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	resp.Totals.ActiveKeys, resp.Totals.RevokedKeys = int(activeKeys), int(revokedKeys)
	for _, q := range []struct {
		sql string
		dst *int
	}{
		{`SELECT COUNT(*) FROM upstream_servers`, &resp.Totals.Upstreams},
		{`SELECT COUNT(*) FROM teams`, &resp.Totals.Teams},
		{`SELECT COUNT(*) FROM users`, &resp.Totals.Users},
	} {
		if err := s.pool.QueryRow(ctx, q.sql).Scan(q.dst); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	if err := s.pool.QueryRow(ctx,
		`SELECT COUNT(*), COALESCE(SUM(prompt_tokens + completion_tokens), 0) FROM usage_events`,
	).Scan(&resp.Totals.Requests, &resp.Totals.TotalTokens); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	writeJSON(w, http.StatusOK, resp)
}

// ── Shadow usage ─────────────────────────────────────────────────────

type shadowViolation struct {
	ID           int64     `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	VirtualKeyID *int64    `json:"virtual_key_id"`
	OwnerType    *string   `json:"owner_type"`
	OwnerID      *int64    `json:"owner_id"`
	OwnerName    string    `json:"owner_name"`
	Model        *string   `json:"model"`
	MatchedRules []string  `json:"matched_rules,omitempty"`
	Path         string    `json:"path"`
}

type firstSeenModel struct {
	Model         string    `json:"model"`
	FirstSeen     time.Time `json:"first_seen"`
	Requests      int64     `json:"requests"`
	UpstreamIDs   []int64   `json:"upstream_ids"`
	UpstreamNames []string  `json:"upstream_names"`
}

type shadowResponse struct {
	AllowlistViolations []shadowViolation `json:"allowlist_violations"`
	BlockedAttempts     []shadowViolation `json:"blocked_attempts"`
	FirstSeenModels     []firstSeenModel  `json:"first_seen_models"`
}

const shadowQueryLimit = 200

// inventoryShadow serves GET /api/admin/inventory/shadow.
func (s *Server) inventoryShadow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	resp := shadowResponse{
		AllowlistViolations: []shadowViolation{},
		BlockedAttempts:     []shadowViolation{},
		FirstSeenModels:     []firstSeenModel{},
	}

	// Allowlist violations: requests rejected by the v2 model allowlist.
	rows, err := s.pool.Query(ctx,
		`SELECT id, created_at, virtual_key_id, owner_type, owner_id, model, path
		 FROM audit_events
		 WHERE verdict = 'blocked' AND 'model_allowlist' = ANY(matched_rules)
		 ORDER BY created_at DESC, id DESC LIMIT $1`, shadowQueryLimit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var v shadowViolation
		if err := rows.Scan(&v.ID, &v.CreatedAt, &v.VirtualKeyID, &v.OwnerType, &v.OwnerID, &v.Model, &v.Path); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		resp.AllowlistViolations = append(resp.AllowlistViolations, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// All blocked attempts (guardrail blocks, allowlist, quarantine).
	rows, err = s.pool.Query(ctx,
		`SELECT id, created_at, virtual_key_id, owner_type, owner_id, model, matched_rules, path
		 FROM audit_events
		 WHERE verdict = 'blocked'
		 ORDER BY created_at DESC, id DESC LIMIT $1`, shadowQueryLimit)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var v shadowViolation
		if err := rows.Scan(&v.ID, &v.CreatedAt, &v.VirtualKeyID, &v.OwnerType, &v.OwnerID, &v.Model, &v.MatchedRules, &v.Path); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		resp.BlockedAttempts = append(resp.BlockedAttempts, v)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// First-seen models: newly introduced models, newest first.
	firstSeen := map[string]struct {
		at       time.Time
		requests int64
	}{}
	rows, err = s.pool.Query(ctx,
		`SELECT model, MIN(created_at), COUNT(*)
		 FROM usage_events WHERE model IS NOT NULL
		 GROUP BY model ORDER BY MIN(created_at) DESC LIMIT 100`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var name string
		var agg struct {
			at       time.Time
			requests int64
		}
		if err := rows.Scan(&name, &agg.at, &agg.requests); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		firstSeen[name] = agg
	}
	rows.Close()

	modelUpstreams := map[string][]int64{}
	rows, err = s.pool.Query(ctx,
		`SELECT DISTINCT model, upstream_server_id FROM usage_events WHERE model IS NOT NULL`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var name string
		var upID int64
		if err := rows.Scan(&name, &upID); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		modelUpstreams[name] = append(modelUpstreams[name], upID)
	}
	rows.Close()
	upNames := s.upstreamNames(ctx, modelUpstreams)
	for name, agg := range firstSeen {
		m := firstSeenModel{Model: name, FirstSeen: agg.at, Requests: agg.requests}
		for _, upID := range modelUpstreams[name] {
			m.UpstreamIDs = append(m.UpstreamIDs, upID)
			m.UpstreamNames = append(m.UpstreamNames, upNames[upID])
		}
		resp.FirstSeenModels = append(resp.FirstSeenModels, m)
	}

	// Resolve owner display names for both violation lists.
	keys := make([]ownerKey, 0, len(resp.AllowlistViolations)+len(resp.BlockedAttempts))
	for _, list := range [][]shadowViolation{resp.AllowlistViolations, resp.BlockedAttempts} {
		for _, v := range list {
			if v.OwnerType != nil && v.OwnerID != nil {
				keys = append(keys, ownerKey{*v.OwnerType, *v.OwnerID})
			}
		}
	}
	names := s.ownerNames(ctx, keys)
	for i := range resp.AllowlistViolations {
		v := &resp.AllowlistViolations[i]
		if v.OwnerType != nil && v.OwnerID != nil {
			v.OwnerName = names[ownerKey{*v.OwnerType, *v.OwnerID}]
		}
	}
	for i := range resp.BlockedAttempts {
		v := &resp.BlockedAttempts[i]
		if v.OwnerType != nil && v.OwnerID != nil {
			v.OwnerName = names[ownerKey{*v.OwnerType, *v.OwnerID}]
		}
	}

	writeJSON(w, http.StatusOK, resp)
}

// ── Shared name resolution ───────────────────────────────────────────

type ownerKey struct {
	typ string
	id  int64
}

// ownerNames batch-resolves team names and user emails for the given owners.
func (s *Server) ownerNames(ctx context.Context, keys []ownerKey) map[ownerKey]string {
	names := make(map[ownerKey]string, len(keys))
	teamIDs := map[int64]struct{}{}
	userIDs := map[int64]struct{}{}
	for _, k := range keys {
		switch k.typ {
		case "team":
			teamIDs[k.id] = struct{}{}
		case "user":
			userIDs[k.id] = struct{}{}
		}
	}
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
					names[ownerKey{"team", id}] = name
				}
			}
			rows.Close()
		}
	}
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
					names[ownerKey{"user", id}] = email
				}
			}
			rows.Close()
		}
	}
	return names
}

// upstreamNames batch-resolves upstream display names. The argument maps
// model → upstream IDs; the result maps upstream ID → name for every ID seen.
func (s *Server) upstreamNames(ctx context.Context, modelUpstreams map[string][]int64) map[int64]string {
	ids := map[int64]struct{}{}
	for _, list := range modelUpstreams {
		for _, id := range list {
			ids[id] = struct{}{}
		}
	}
	names := make(map[int64]string, len(ids))
	if len(ids) == 0 {
		return names
	}
	idList := make([]int64, 0, len(ids))
	for id := range ids {
		idList = append(idList, id)
	}
	rows, err := s.pool.Query(ctx, `SELECT id, name FROM upstream_servers WHERE id = ANY($1)`, idList)
	if err != nil {
		return names
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var name string
		if err := rows.Scan(&id, &name); err == nil {
			names[id] = name
		}
	}
	return names
}
