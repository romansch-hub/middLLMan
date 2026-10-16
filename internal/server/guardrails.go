package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/romansch-hub/middLLMan/internal/guardrails"
)

// This file implements the v2 guardrails admin API and audit log
// (docs/plan-v2-guardrails.md, milestone 5): policy/rule CRUD, the built-in
// kinds catalog, the dry-run test endpoint, audit query + CSV export +
// summary, and the streaming response masker used by the proxy (milestone 6).

// ── API shapes ───────────────────────────────────────────────────────

type guardrailRule struct {
	ID       int64  `json:"id"`
	PolicyID int64  `json:"policy_id"`
	Type     string `json:"type"`
	Kind     string `json:"kind"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"`
	Action   string `json:"action"`
	MaskWith string `json:"mask_with"`
	Enabled  bool   `json:"enabled"`
}

type guardrailPolicy struct {
	ID        int64           `json:"id"`
	Name      string          `json:"name"`
	ScopeType string          `json:"scope_type"`
	ScopeID   *int64          `json:"scope_id"`
	Enabled   bool            `json:"enabled"`
	Priority  int             `json:"priority"`
	CreatedAt time.Time       `json:"created_at"`
	Rules     []guardrailRule `json:"rules"`
}

// guardrailPolicyCreate accepts optional inline rules so the UI can create a
// policy with its rule set in one call. Enabled/Priority default to
// true/0.
type guardrailPolicyCreate struct {
	Name      string                 `json:"name"`
	ScopeType string                 `json:"scope_type"`
	ScopeID   *int64                 `json:"scope_id"`
	Enabled   *bool                  `json:"enabled"`
	Priority  *int                   `json:"priority"`
	Rules     []guardrailRuleRequest `json:"rules"`
}

// guardrailPolicyUpdate is a full replace of the policy's mutable fields
// (mirrors updateTeam): rules are managed through the rule endpoints.
type guardrailPolicyUpdate struct {
	Name      string `json:"name"`
	ScopeType string `json:"scope_type"`
	ScopeID   *int64 `json:"scope_id"`
	Enabled   bool   `json:"enabled"`
	Priority  int    `json:"priority"`
}

// guardrailRuleRequest carries the client-editable rule fields; Target
// defaults to "both", Action to "log", Enabled to true.
type guardrailRuleRequest struct {
	Type     string `json:"type"`
	Kind     string `json:"kind"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"`
	Action   string `json:"action"`
	MaskWith string `json:"mask_with"`
	Enabled  *bool  `json:"enabled"`
}

// guardrailRulePatch uses pointers for PATCH semantics: nil = unchanged.
type guardrailRulePatch struct {
	Type     *string `json:"type"`
	Kind     *string `json:"kind"`
	Pattern  *string `json:"pattern"`
	Target   *string `json:"target"`
	Action   *string `json:"action"`
	MaskWith *string `json:"mask_with"`
	Enabled  *bool   `json:"enabled"`
}

var (
	guardrailScopeTypes = map[string]bool{"global": true, "upstream": true, "team": true, "key": true}
	guardrailRuleTypes  = map[string]bool{
		"secret": true, "pii": true, "injection": true, "toxicity": true,
		"custom_regex": true, "keyword": true,
	}
	guardrailActionSet = map[string]bool{"block": true, "mask": true, "warn": true, "log": true}
	guardrailTargetSet = map[string]bool{"request": true, "response": true, "both": true}
	auditVerdictSet    = map[string]bool{"allowed": true, "warned": true, "masked": true, "blocked": true}
	auditOwnerTypeSet  = map[string]bool{"team": true, "user": true}
)

// normalizeAllowlist maps a client allowlist to its storage form: nil or
// empty becomes nil (SQL NULL = all models allowed). The proxy treats NULL
// and '{}' identically, but NULL keeps the rows clean.
func normalizeAllowlist(list *[]string) []string {
	if list == nil || len(*list) == 0 {
		return nil
	}
	return *list
}

func strVal(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ── Loading + conversion ─────────────────────────────────────────────

const guardrailPolicyQuery = `SELECT p.id, p.name, p.scope_type, p.scope_id, p.enabled, p.priority, p.created_at,
		r.id, r.type, r.kind, r.pattern, r.target, r.action, r.mask_with, r.enabled
	FROM guardrail_policies p
	LEFT JOIN guardrail_rules r ON r.policy_id = p.id`

// loadGuardrailPolicies loads all policies with their rules in one query and
// groups the rule rows in Go. Policies always serialize rules as [] (never
// null).
func loadGuardrailPolicies(ctx context.Context, pool *pgxpool.Pool) ([]guardrailPolicy, error) {
	rows, err := pool.Query(ctx, guardrailPolicyQuery+` ORDER BY p.id, r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	policies := []guardrailPolicy{}
	byID := map[int64]int{}
	for rows.Next() {
		var pID int64
		var name, scopeType string
		var scopeID *int64
		var enabled bool
		var priority int
		var createdAt time.Time
		// Rule columns come from a LEFT JOIN: all nullable when the policy
		// has no rules.
		var rID *int64
		var rType, rTarget, rAction *string
		var rKind, rPattern, rMaskWith *string
		var rEnabled *bool
		if err := rows.Scan(&pID, &name, &scopeType, &scopeID, &enabled, &priority, &createdAt,
			&rID, &rType, &rKind, &rPattern, &rTarget, &rAction, &rMaskWith, &rEnabled); err != nil {
			return nil, err
		}
		idx, ok := byID[pID]
		if !ok {
			policies = append(policies, guardrailPolicy{
				ID: pID, Name: name, ScopeType: scopeType, ScopeID: scopeID,
				Enabled: enabled, Priority: priority, CreatedAt: createdAt,
				Rules: []guardrailRule{},
			})
			idx = len(policies) - 1
			byID[pID] = idx
		}
		if rID != nil {
			policies[idx].Rules = append(policies[idx].Rules, guardrailRule{
				ID: *rID, PolicyID: pID, Type: strVal(rType), Kind: strVal(rKind),
				Pattern: strVal(rPattern), Target: strVal(rTarget), Action: strVal(rAction),
				MaskWith: strVal(rMaskWith), Enabled: rEnabled != nil && *rEnabled,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return policies, nil
}

// getGuardrailPolicy loads one policy with its rules.
func getGuardrailPolicy(ctx context.Context, pool *pgxpool.Pool, id int64) (*guardrailPolicy, error) {
	rows, err := pool.Query(ctx, guardrailPolicyQuery+` WHERE p.id = $1 ORDER BY r.id`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var p *guardrailPolicy
	for rows.Next() {
		var pID int64
		var name, scopeType string
		var scopeID *int64
		var enabled bool
		var priority int
		var createdAt time.Time
		// Rule columns come from a LEFT JOIN: all nullable when the policy
		// has no rules.
		var rID *int64
		var rType, rTarget, rAction *string
		var rKind, rPattern, rMaskWith *string
		var rEnabled *bool
		if err := rows.Scan(&pID, &name, &scopeType, &scopeID, &enabled, &priority, &createdAt,
			&rID, &rType, &rKind, &rPattern, &rTarget, &rAction, &rMaskWith, &rEnabled); err != nil {
			return nil, err
		}
		if p == nil {
			p = &guardrailPolicy{
				ID: pID, Name: name, ScopeType: scopeType, ScopeID: scopeID,
				Enabled: enabled, Priority: priority, CreatedAt: createdAt,
				Rules: []guardrailRule{},
			}
		}
		if rID != nil {
			p.Rules = append(p.Rules, guardrailRule{
				ID: *rID, PolicyID: pID, Type: strVal(rType), Kind: strVal(rKind),
				Pattern: strVal(rPattern), Target: strVal(rTarget), Action: strVal(rAction),
				MaskWith: strVal(rMaskWith), Enabled: rEnabled != nil && *rEnabled,
			})
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if p == nil {
		return nil, pgx.ErrNoRows
	}
	return p, nil
}

// enginePolicies converts the API representation to the engine's Policy type.
func enginePolicies(policies []guardrailPolicy) []guardrails.Policy {
	out := make([]guardrails.Policy, 0, len(policies))
	for _, p := range policies {
		rules := make([]guardrails.Rule, 0, len(p.Rules))
		for _, r := range p.Rules {
			rules = append(rules, guardrails.Rule{
				ID: r.ID, Type: r.Type, Kind: r.Kind, Pattern: r.Pattern,
				Target: r.Target, Action: r.Action, MaskWith: r.MaskWith, Enabled: r.Enabled,
			})
		}
		out = append(out, guardrails.Policy{
			ID: p.ID, Name: p.Name, Scope: guardrails.Scope{Type: p.ScopeType, ID: p.ScopeID},
			Enabled: p.Enabled, Priority: p.Priority, Rules: rules,
		})
	}
	return out
}

// ── Validation ───────────────────────────────────────────────────────

// validatePolicyScopeShape checks the scope_type/scope_id pairing (the DB
// CHECK constraint); existence of scope_id is checked separately.
func validatePolicyScopeShape(scopeType string, scopeID *int64) error {
	switch scopeType {
	case "global":
		if scopeID != nil {
			return errors.New("global policies must not set scope_id")
		}
	case "upstream", "team", "key":
		if scopeID == nil {
			return fmt.Errorf("%s policies require scope_id", scopeType)
		}
	default:
		return errors.New("scope_type must be one of: global, upstream, team, key")
	}
	return nil
}

// policyScopeTable maps a non-global scope type to the table its scope_id
// references.
func policyScopeTable(scopeType string) (string, bool) {
	switch scopeType {
	case "upstream":
		return "upstream_servers", true
	case "team":
		return "teams", true
	case "key":
		return "virtual_keys", true
	}
	return "", false
}

// ruleFromRequest applies the field defaults and converts a rule request to
// the engine's Rule type. The ID is assigned by the caller.
func ruleFromRequest(req guardrailRuleRequest, id int64) guardrails.Rule {
	target := req.Target
	if target == "" {
		target = "both"
	}
	action := req.Action
	if action == "" {
		action = "log"
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return guardrails.Rule{
		ID: id, Type: req.Type, Kind: req.Kind, Pattern: req.Pattern,
		Target: target, Action: action, MaskWith: req.MaskWith, Enabled: enabled,
	}
}

// validateGuardrailRule checks one rule end-to-end, including a compile
// check through the engine (so a bad custom regex is rejected at write time,
// not at request time).
func validateGuardrailRule(r guardrails.Rule) error {
	if !guardrailRuleTypes[r.Type] {
		return fmt.Errorf("type must be one of: secret, pii, injection, toxicity, custom_regex, keyword")
	}
	switch r.Type {
	case "custom_regex", "keyword":
		if r.Pattern == "" {
			return fmt.Errorf("%s rules require a pattern", r.Type)
		}
	default:
		if !kindExists(r.Type, r.Kind) {
			return fmt.Errorf("unknown %s kind %q", r.Type, r.Kind)
		}
	}
	if !guardrailTargetSet[r.Target] {
		return errors.New("target must be one of: request, response, both")
	}
	if !guardrailActionSet[r.Action] {
		return errors.New("action must be one of: block, mask, warn, log")
	}
	// Compile check: force Enabled so NewEngine actually compiles the rule.
	if _, err := guardrails.NewEngine([]guardrails.Rule{{ID: r.ID, Type: r.Type, Kind: r.Kind, Pattern: r.Pattern, Target: r.Target, Action: r.Action, MaskWith: r.MaskWith, Enabled: true}}); err != nil {
		return err
	}
	return nil
}

// kindExists reports whether kind is a built-in detector of the given type.
func kindExists(ruleType, kind string) bool {
	for _, ki := range guardrails.Kinds()[ruleType] {
		if ki.Kind == kind {
			return true
		}
	}
	return false
}

// isUniqueViolation reports whether err is a Postgres unique violation.
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// ── Policy CRUD ──────────────────────────────────────────────────────

func (s *Server) listGuardrailPolicies(w http.ResponseWriter, r *http.Request) {
	policies, err := loadGuardrailPolicies(r.Context(), s.pool)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, policies)
}

func (s *Server) createGuardrailPolicy(w http.ResponseWriter, r *http.Request) {
	var req guardrailPolicyCreate
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if err := validatePolicyScopeShape(req.ScopeType, req.ScopeID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if table, ok := policyScopeTable(req.ScopeType); ok {
		var exists bool
		if err := s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id = $1)`, *req.ScopeID).Scan(&exists); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		} else if !exists {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("%s %d not found", req.ScopeType, *req.ScopeID)})
			return
		}
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	priority := 0
	if req.Priority != nil {
		priority = *req.Priority
	}
	// Validate the inline rules before opening the transaction.
	rules := make([]guardrails.Rule, 0, len(req.Rules))
	for i, rr := range req.Rules {
		rule := ruleFromRequest(rr, int64(i+1))
		if err := validateGuardrailRule(rule); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		rules = append(rules, rule)
	}

	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer tx.Rollback(r.Context())

	var id int64
	err = tx.QueryRow(r.Context(),
		`INSERT INTO guardrail_policies (name, scope_type, scope_id, enabled, priority)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		name, req.ScopeType, req.ScopeID, enabled, priority,
	).Scan(&id)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a policy with this name already exists in this scope"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for _, rule := range rules {
		_, err = tx.Exec(r.Context(),
			`INSERT INTO guardrail_rules (policy_id, type, kind, pattern, target, action, mask_with, enabled)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			id, rule.Type, nullStr(rule.Kind), nullStr(rule.Pattern), rule.Target, rule.Action,
			nullStr(rule.MaskWith), rule.Enabled)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	p, err := getGuardrailPolicy(r.Context(), s.pool, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, p)
}

func (s *Server) updateGuardrailPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req guardrailPolicyUpdate
	if !decodeJSON(w, r, &req) {
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "name is required"})
		return
	}
	if err := validatePolicyScopeShape(req.ScopeType, req.ScopeID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if table, ok := policyScopeTable(req.ScopeType); ok {
		var exists bool
		if err := s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM `+table+` WHERE id = $1)`, *req.ScopeID).Scan(&exists); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		} else if !exists {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("%s %d not found", req.ScopeType, *req.ScopeID)})
			return
		}
	}

	tag, err := s.pool.Exec(r.Context(),
		`UPDATE guardrail_policies SET name = $1, scope_type = $2, scope_id = $3, enabled = $4, priority = $5
		 WHERE id = $6`,
		name, req.ScopeType, req.ScopeID, req.Enabled, req.Priority, id)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a policy with this name already exists in this scope"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	p, err := getGuardrailPolicy(r.Context(), s.pool, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (s *Server) deleteGuardrailPolicy(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	// Rules are removed by ON DELETE CASCADE.
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM guardrail_policies WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func nullStr(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// ── Rule CRUD ────────────────────────────────────────────────────────

func (s *Server) listGuardrailRules(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var exists bool
	if err := s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM guardrail_policies WHERE id = $1)`, id).Scan(&exists); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	rows, err := s.pool.Query(r.Context(),
		`SELECT id, policy_id, type, kind, pattern, target, action, mask_with, enabled
		 FROM guardrail_rules WHERE policy_id = $1 ORDER BY id`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	rules := []guardrailRule{}
	for rows.Next() {
		rule, err := scanGuardrailRule(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

// ruleScanner is satisfied by both pgx.Rows and pgx.Row.
type ruleScanner interface {
	Scan(dest ...any) error
}

func scanGuardrailRule(row ruleScanner) (guardrailRule, error) {
	var r guardrailRule
	var kind, pattern, maskWith *string
	err := row.Scan(&r.ID, &r.PolicyID, &r.Type, &kind, &pattern, &r.Target, &r.Action, &maskWith, &r.Enabled)
	if err != nil {
		return r, err
	}
	r.Kind = strVal(kind)
	r.Pattern = strVal(pattern)
	r.MaskWith = strVal(maskWith)
	return r, nil
}

func (s *Server) createGuardrailRule(w http.ResponseWriter, r *http.Request) {
	policyID, ok := pathID(w, r)
	if !ok {
		return
	}
	var exists bool
	if err := s.pool.QueryRow(r.Context(), `SELECT EXISTS(SELECT 1 FROM guardrail_policies WHERE id = $1)`, policyID).Scan(&exists); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "policy not found"})
		return
	}
	var req guardrailRuleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	rule := ruleFromRequest(req, 0)
	if err := validateGuardrailRule(rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	created, err := scanGuardrailRule(s.pool.QueryRow(r.Context(),
		`INSERT INTO guardrail_rules (policy_id, type, kind, pattern, target, action, mask_with, enabled)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		 RETURNING id, policy_id, type, kind, pattern, target, action, mask_with, enabled`,
		policyID, rule.Type, nullStr(rule.Kind), nullStr(rule.Pattern), rule.Target, rule.Action,
		nullStr(rule.MaskWith), rule.Enabled,
	))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) updateGuardrailRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	existing, err := scanGuardrailRule(s.pool.QueryRow(r.Context(),
		`SELECT id, policy_id, type, kind, pattern, target, action, mask_with, enabled
		 FROM guardrail_rules WHERE id = $1`, id))
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	var req guardrailRulePatch
	if !decodeJSON(w, r, &req) {
		return
	}
	// Merge the patch over the stored rule, then validate the result.
	merged := existing
	if req.Type != nil {
		merged.Type = *req.Type
	}
	if req.Kind != nil {
		merged.Kind = *req.Kind
	}
	if req.Pattern != nil {
		merged.Pattern = *req.Pattern
	}
	if req.Target != nil {
		merged.Target = *req.Target
	}
	if req.Action != nil {
		merged.Action = *req.Action
	}
	if req.MaskWith != nil {
		merged.MaskWith = *req.MaskWith
	}
	if req.Enabled != nil {
		merged.Enabled = *req.Enabled
	}
	rule := guardrails.Rule{
		ID: merged.ID, Type: merged.Type, Kind: merged.Kind, Pattern: merged.Pattern,
		Target: merged.Target, Action: merged.Action, MaskWith: merged.MaskWith, Enabled: merged.Enabled,
	}
	if err := validateGuardrailRule(rule); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	sets := []string{}
	args := []any{}
	add := func(column string, value any) {
		args = append(args, value)
		sets = append(sets, fmt.Sprintf("%s = $%d", column, len(args)))
	}
	if req.Type != nil {
		add("type", merged.Type)
	}
	if req.Kind != nil {
		add("kind", nullStr(merged.Kind))
	}
	if req.Pattern != nil {
		add("pattern", nullStr(merged.Pattern))
	}
	if req.Target != nil {
		add("target", merged.Target)
	}
	if req.Action != nil {
		add("action", merged.Action)
	}
	if req.MaskWith != nil {
		add("mask_with", nullStr(merged.MaskWith))
	}
	if req.Enabled != nil {
		add("enabled", merged.Enabled)
	}
	if len(sets) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no fields to update"})
		return
	}

	args = append(args, id)
	query := `UPDATE guardrail_rules SET ` + strings.Join(sets, ", ") +
		fmt.Sprintf(` WHERE id = $%d RETURNING id, policy_id, type, kind, pattern, target, action, mask_with, enabled`, len(args))
	updated, err := scanGuardrailRule(s.pool.QueryRow(r.Context(), query, args...))
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) deleteGuardrailRule(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM guardrail_rules WHERE id = $1`, id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "rule not found"})
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ── Kinds catalog ────────────────────────────────────────────────────

type guardrailKindGroup struct {
	Type  string                `json:"type"`
	Kinds []guardrails.KindInfo `json:"kinds"`
}

// guardrailKinds serves the built-in detector catalog plus the enum values
// the policy editor needs.
func (s *Server) guardrailKinds(w http.ResponseWriter, r *http.Request) {
	byType := guardrails.Kinds()
	groups := make([]guardrailKindGroup, 0, len(byType))
	for typ, infos := range byType {
		groups = append(groups, guardrailKindGroup{Type: typ, Kinds: infos})
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Type < groups[j].Type })
	writeJSON(w, http.StatusOK, map[string]any{
		"types":        groups,
		"custom_types": []string{"custom_regex", "keyword"},
		"actions":      []string{"block", "mask", "warn", "log"},
		"targets":      []string{"request", "response", "both"},
		"scopes":       []string{"global", "upstream", "team", "key"},
	})
}

// ── Test endpoint (dry run, never proxies) ───────────────────────────

type guardrailTestRequest struct {
	// Payload is the raw body text to inspect (JSON or plain text).
	Payload string `json:"payload"`
	// Target is "request" (default) or "response".
	Target string `json:"target"`
	// Rules, when non-empty, are inspected as an inline rule set (IDs are
	// assigned 1..n) instead of resolving the stored policies.
	Rules []guardrailRuleRequest `json:"rules"`
	// Scope selects which stored policies apply when Rules is empty.
	Scope *guardrailTestScope `json:"scope"`
}

type guardrailTestScope struct {
	KeyID      int64 `json:"key_id"`
	TeamID     int64 `json:"team_id"`
	UpstreamID int64 `json:"upstream_id"`
}

func (s *Server) testGuardrails(w http.ResponseWriter, r *http.Request) {
	var req guardrailTestRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if int64(len(req.Payload)) > s.cfg.GuardrailsMaxBodyBytes {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "payload exceeds the inspection size cap"})
		return
	}
	target := req.Target
	if target == "" {
		target = "request"
	}
	if target != "request" && target != "response" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "target must be request or response"})
		return
	}

	var engine *guardrails.Engine
	if len(req.Rules) > 0 {
		rules := make([]guardrails.Rule, 0, len(req.Rules))
		for i, rr := range req.Rules {
			rule := ruleFromRequest(rr, int64(i+1))
			if err := validateGuardrailRule(rule); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			rules = append(rules, rule)
		}
		var err error
		engine, err = guardrails.NewEngine(rules)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	} else {
		policies, err := loadGuardrailPolicies(r.Context(), s.pool)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		reqScope := guardrails.RequestScope{}
		if req.Scope != nil {
			reqScope = guardrails.RequestScope{KeyID: req.Scope.KeyID, TeamID: req.Scope.TeamID, UpstreamID: req.Scope.UpstreamID}
		}
		engine, err = guardrails.NewEngine(guardrails.ResolveRules(enginePolicies(policies), reqScope))
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
	}

	body := []byte(req.Payload)
	var verdict guardrails.Verdict
	var findings []guardrails.Finding
	var masked []byte
	if target == "request" {
		verdict, findings, masked = engine.InspectRequest(body)
	} else {
		verdict, findings, masked = engine.InspectResponse(body)
	}
	if findings == nil {
		findings = []guardrails.Finding{}
	}
	var maskedOut *string
	if verdict != guardrails.VerdictBlock && len(masked) > 0 && !bytes.Equal(masked, body) {
		m := string(masked)
		maskedOut = &m
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"verdict":  verdict.String(),
		"findings": findings,
		"masked":   maskedOut,
	})
}

// errGuardrailsFailClosed marks a guardrail engine compile failure that must
// reject the request (MLLM_GUARDRAILS_FAIL_MODE=closed) instead of failing
// open.
var errGuardrailsFailClosed = errors.New("guardrail engine error (fail-closed)")

// buildGuardrailEngine loads the stored policies, resolves the effective
// rule set for the request's key/team/upstream scope, and compiles the
// engine. Policies are loaded per request — no cache — so policy edits take
// effect immediately (documented in docs/plan-v2-guardrails.md).
//
// A policy-load failure is a server fault (500). A rule-compile failure
// fails open (log + empty engine) by default, or returns
// errGuardrailsFailClosed when MLLM_GUARDRAILS_FAIL_MODE=closed.
func (s *Server) buildGuardrailEngine(ctx context.Context, keyID, teamID, upstreamID int64) (*guardrails.Engine, error) {
	policies, err := loadGuardrailPolicies(ctx, s.pool)
	if err != nil {
		return nil, err
	}
	rules := guardrails.ResolveRules(enginePolicies(policies),
		guardrails.RequestScope{KeyID: keyID, TeamID: teamID, UpstreamID: upstreamID})
	engine, err := guardrails.NewEngine(rules)
	if err != nil {
		if s.cfg.GuardrailsFailClosed {
			return nil, errGuardrailsFailClosed
		}
		log.Printf("guardrails: engine error, failing open: %v", err)
		return guardrails.NewEngine(nil)
	}
	return engine, nil
}

// containsString reports whether list contains s.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ── Audit log ────────────────────────────────────────────────────────

// auditRecord accumulates one audit_events row for a proxied request. The
// verdict is the most severe outcome across the request and response
// inspections; matched is the deduplicated union of rule kinds.
type auditRecord struct {
	keyID            int64
	upstreamID       int64
	ownerType        string
	ownerID          int64
	method           string
	path             string
	model            string
	start            time.Time
	verdict          guardrails.Verdict
	matched          []string
	promptTokens     *int64
	completionTokens *int64
}

func newAuditRecord(keyID, upstreamID int64, ownerType string, ownerID int64, method, path string) *auditRecord {
	return &auditRecord{
		keyID: keyID, upstreamID: upstreamID, ownerType: ownerType, ownerID: ownerID,
		method: method, path: path, start: time.Now(),
	}
}

// addVerdict folds an inspection outcome into the record.
func (a *auditRecord) addVerdict(v guardrails.Verdict, kinds []string) {
	if v > a.verdict {
		a.verdict = v
	}
	a.matched = mergeKinds(a.matched, kinds)
}

// write inserts the audit row. Audit writes never fail the request: an
// error is logged and dropped.
func (a *auditRecord) write(ctx context.Context, pool *pgxpool.Pool) {
	latency := time.Since(a.start).Milliseconds()
	matched := a.matched
	if matched == nil {
		matched = []string{} // matched_rules is NOT NULL DEFAULT '{}'
	}
	var ownerType any
	var ownerID any
	if a.ownerType != "" {
		ownerType = a.ownerType
		ownerID = nullableID(a.ownerID)
	}
	var model any
	if a.model != "" {
		model = a.model
	}
	_, err := pool.Exec(ctx,
		`INSERT INTO audit_events
		   (virtual_key_id, owner_type, owner_id, upstream_server_id, method, path, verdict, matched_rules, prompt_tokens, completion_tokens, latency_ms, model)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
		nullableID(a.keyID), ownerType, ownerID, nullableID(a.upstreamID),
		a.method, a.path, a.verdict.String(), matched,
		a.promptTokens, a.completionTokens, latency, model)
	if err != nil {
		log.Printf("audit: write failed: %v", err)
	}
}

// nullableID maps 0 to SQL NULL (unknown dimension).
func nullableID(id int64) any {
	if id == 0 {
		return nil
	}
	return id
}

// mergeKinds returns the deduplicated union of dst and src, order preserved.
func mergeKinds(dst, src []string) []string {
	if len(src) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(src))
	for _, k := range dst {
		seen[k] = struct{}{}
	}
	out := dst
	for _, k := range src {
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, k)
		}
	}
	return out
}

// auditEvent is the API representation of one audit_events row.
type auditEvent struct {
	ID               int64     `json:"id"`
	CreatedAt        time.Time `json:"created_at"`
	Verdict          string    `json:"verdict"`
	Method           string    `json:"method"`
	Path             string    `json:"path"`
	Model            *string   `json:"model,omitempty"`
	OwnerType        *string   `json:"owner_type"`
	OwnerID          *int64    `json:"owner_id"`
	OwnerName        string    `json:"owner_name,omitempty"`
	VirtualKeyID     *int64    `json:"virtual_key_id"`
	UpstreamServerID *int64    `json:"upstream_server_id"`
	UpstreamName     string    `json:"upstream_name,omitempty"`
	MatchedRules     []string  `json:"matched_rules"`
	PromptTokens     *int64    `json:"prompt_tokens"`
	CompletionTokens *int64    `json:"completion_tokens"`
	LatencyMS        *int64    `json:"latency_ms"`
	RedteamRunID     *int64    `json:"redteam_run_id,omitempty"`
}

const auditEventColumns = `id, virtual_key_id, owner_type, owner_id, upstream_server_id,
	method, path, verdict, matched_rules, prompt_tokens, completion_tokens, latency_ms, created_at, model, redteam_run_id`

func scanAuditEvent(row ruleScanner) (auditEvent, error) {
	var e auditEvent
	var ownerType *string
	err := row.Scan(&e.ID, &e.VirtualKeyID, &ownerType, &e.OwnerID, &e.UpstreamServerID,
		&e.Method, &e.Path, &e.Verdict, &e.MatchedRules,
		&e.PromptTokens, &e.CompletionTokens, &e.LatencyMS, &e.CreatedAt, &e.Model, &e.RedteamRunID)
	if err != nil {
		return e, err
	}
	e.OwnerType = ownerType
	if e.MatchedRules == nil {
		e.MatchedRules = []string{}
	}
	return e, nil
}

// auditFilter is the shared query filter for the audit list/export/summary
// endpoints.
type auditFilter struct {
	verdict   string
	ownerType string
	ownerID   int64
	rule      string
	from      time.Time
	to        time.Time
	hasFrom   bool
	hasTo     bool
}

// parseAuditFilter reads the audit query parameters. It also returns the
// pagination (limit/offset) used by the list endpoint.
func parseAuditFilter(r *http.Request) (auditFilter, int, int, error) {
	var f auditFilter
	q := r.URL.Query()
	bad := func(msg string) (auditFilter, int, int, error) {
		return f, 0, 0, errors.New(msg)
	}
	if v := q.Get("verdict"); v != "" {
		if !auditVerdictSet[v] {
			return bad("verdict must be one of: allowed, warned, masked, blocked")
		}
		f.verdict = v
	}
	if v := q.Get("owner_type"); v != "" {
		if !auditOwnerTypeSet[v] {
			return bad("owner_type must be one of: team, user")
		}
		f.ownerType = v
	}
	if v := q.Get("owner_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil || id <= 0 {
			return bad("owner_id must be a positive integer")
		}
		f.ownerID = id
	}
	f.rule = strings.TrimSpace(q.Get("rule"))
	parseTime := func(raw string, endOfDay bool) (time.Time, error) {
		if t, err := time.Parse(time.RFC3339, raw); err == nil {
			return t, nil
		}
		if endOfDay {
			if t, err := time.Parse("2006-01-02", raw); err == nil {
				return t.Add(24*time.Hour - time.Nanosecond), nil
			}
		}
		return time.Time{}, fmt.Errorf("invalid time %q (want RFC3339 or YYYY-MM-DD)", raw)
	}
	if v := q.Get("from"); v != "" {
		t, err := parseTime(v, false)
		if err != nil {
			return bad(err.Error())
		}
		f.from, f.hasFrom = t, true
	}
	if v := q.Get("to"); v != "" {
		t, err := parseTime(v, true)
		if err != nil {
			return bad(err.Error())
		}
		f.to, f.hasTo = t, true
	}
	limit := 100
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return bad("limit must be between 1 and 1000")
		}
		limit = n
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return bad("offset must be a non-negative integer")
		}
		offset = n
	}
	return f, limit, offset, nil
}

// where builds the SQL WHERE clause and its arguments.
func (f auditFilter) where() (string, []any) {
	conds := []string{}
	args := []any{}
	add := func(cond string, value any) {
		args = append(args, value)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.verdict != "" {
		add("verdict = $%d", f.verdict)
	}
	if f.ownerType != "" {
		add("owner_type = $%d", f.ownerType)
	}
	if f.ownerID != 0 {
		add("owner_id = $%d", f.ownerID)
	}
	if f.rule != "" {
		add("matched_rules @> ARRAY[$%d]::text[]", f.rule)
	}
	if f.hasFrom {
		add("created_at >= $%d", f.from)
	}
	if f.hasTo {
		add("created_at <= $%d", f.to)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// listAudit returns a page of audit events with the total count.
func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	f, limit, offset, err := parseAuditFilter(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	where, args := f.where()

	var total int
	if err := s.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM audit_events`+where, args...).Scan(&total); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	qargs := make([]any, 0, len(args)+2)
	qargs = append(qargs, args...)
	qargs = append(qargs, limit, offset)
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+auditEventColumns+` FROM audit_events`+where+
			` ORDER BY created_at DESC, id DESC LIMIT $`+strconv.Itoa(len(qargs)-1)+
			` OFFSET $`+strconv.Itoa(len(qargs)), qargs...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	events := []auditEvent{}
	for rows.Next() {
		e, err := scanAuditEvent(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		events = append(events, e)
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	s.resolveAuditNames(r.Context(), events)
	writeJSON(w, http.StatusOK, map[string]any{"events": events, "total": total})
}

// resolveAuditNames batch-resolves owner and upstream display names.
func (s *Server) resolveAuditNames(ctx context.Context, events []auditEvent) {
	teamIDs := map[int64]struct{}{}
	userIDs := map[int64]struct{}{}
	upstreamIDs := map[int64]struct{}{}
	for _, e := range events {
		if e.OwnerID != nil {
			switch strVal(e.OwnerType) {
			case "team":
				teamIDs[*e.OwnerID] = struct{}{}
			case "user":
				userIDs[*e.OwnerID] = struct{}{}
			}
		}
		if e.UpstreamServerID != nil {
			upstreamIDs[*e.UpstreamServerID] = struct{}{}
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
	upstreamNames := map[int64]string{}
	if len(upstreamIDs) > 0 {
		ids := make([]int64, 0, len(upstreamIDs))
		for id := range upstreamIDs {
			ids = append(ids, id)
		}
		if rows, err := s.pool.Query(ctx, `SELECT id, name FROM upstream_servers WHERE id = ANY($1)`, ids); err == nil {
			for rows.Next() {
				var id int64
				var name string
				if err := rows.Scan(&id, &name); err == nil {
					upstreamNames[id] = name
				}
			}
			rows.Close()
		}
	}

	for i := range events {
		if events[i].OwnerID != nil {
			switch strVal(events[i].OwnerType) {
			case "team":
				events[i].OwnerName = teamNames[*events[i].OwnerID]
			case "user":
				events[i].OwnerName = userNames[*events[i].OwnerID]
			}
		}
		if events[i].UpstreamServerID != nil {
			events[i].UpstreamName = upstreamNames[*events[i].UpstreamServerID]
		}
	}
}

// exportAudit streams the audit log as CSV (same filters as listAudit,
// capped at 100k rows).
func (s *Server) exportAudit(w http.ResponseWriter, r *http.Request) {
	f, _, _, err := parseAuditFilter(r)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	where, args := f.where()
	const maxExportRows = 100000
	qargs := make([]any, 0, len(args)+1)
	qargs = append(qargs, args...)
	qargs = append(qargs, maxExportRows)
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+auditEventColumns+` FROM audit_events`+where+
			` ORDER BY created_at DESC, id DESC LIMIT $`+strconv.Itoa(len(qargs)), qargs...)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="middllman-audit.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	cw.Write([]string{"id", "created_at", "verdict", "method", "path",
		"owner_type", "owner_id", "owner_name", "virtual_key_id",
		"upstream_server_id", "upstream_name", "matched_rules",
		"prompt_tokens", "completion_tokens", "latency_ms"})

	// Names are resolved lazily per distinct ID and cached (the distinct
	// owner/upstream count is small in practice).
	teamNames := map[int64]string{}
	userNames := map[int64]string{}
	upstreamNames := map[int64]string{}
	nameFor := func(table string, id int64, cache map[int64]string) string {
		if name, ok := cache[id]; ok {
			return name
		}
		var name string
		if err := s.pool.QueryRow(r.Context(), `SELECT name FROM `+table+` WHERE id = $1`, id).Scan(&name); err != nil {
			name = ""
		}
		cache[id] = name
		return name
	}
	emailFor := func(id int64) string {
		if name, ok := userNames[id]; ok {
			return name
		}
		var email string
		if err := s.pool.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, id).Scan(&email); err != nil {
			email = ""
		}
		userNames[id] = email
		return email
	}

	for rows.Next() {
		e, err := scanAuditEvent(rows)
		if err != nil {
			log.Printf("audit: export scan failed: %v", err)
			break
		}
		ownerType := strVal(e.OwnerType)
		ownerName := ""
		if e.OwnerID != nil {
			if ownerType == "team" {
				ownerName = nameFor("teams", *e.OwnerID, teamNames)
			} else if ownerType == "user" {
				ownerName = emailFor(*e.OwnerID)
			}
		}
		upstreamName := ""
		if e.UpstreamServerID != nil {
			upstreamName = nameFor("upstream_servers", *e.UpstreamServerID, upstreamNames)
		}
		cw.Write([]string{
			strconv.FormatInt(e.ID, 10),
			e.CreatedAt.UTC().Format(time.RFC3339),
			e.Verdict, e.Method, e.Path,
			ownerType, int64Str(e.OwnerID), ownerName, int64Str(e.VirtualKeyID),
			int64Str(e.UpstreamServerID), upstreamName, strings.Join(e.MatchedRules, ";"),
			int64Str(e.PromptTokens), int64Str(e.CompletionTokens), int64Str(e.LatencyMS),
		})
	}
	cw.Flush()
}

func int64Str(v *int64) string {
	if v == nil {
		return ""
	}
	return strconv.FormatInt(*v, 10)
}

// auditSummary aggregates the audit log over a time window (default: the
// last 24 hours) for the Security overview page.
func (s *Server) auditSummary(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	to := time.Now()
	from := to.Add(-24 * time.Hour)
	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "from must be RFC3339"})
			return
		}
		from = t
	}
	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "to must be RFC3339"})
			return
		}
		to = t
	}
	window := ` WHERE created_at >= $1 AND created_at <= $2`
	args := []any{from, to}

	var total int
	if err := s.pool.QueryRow(r.Context(), `SELECT COUNT(*) FROM audit_events`+window, args...).Scan(&total); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	byVerdict := map[string]int{"allowed": 0, "warned": 0, "masked": 0, "blocked": 0}
	if rows, err := s.pool.Query(r.Context(),
		`SELECT verdict, COUNT(*) FROM audit_events`+window+` GROUP BY verdict`, args...); err == nil {
		for rows.Next() {
			var verdict string
			var n int
			if err := rows.Scan(&verdict, &n); err == nil {
				byVerdict[verdict] = n
			}
		}
		rows.Close()
	}

	type ruleCount struct {
		Rule  string `json:"rule"`
		Count int    `json:"count"`
	}
	topRules := []ruleCount{}
	if rows, err := s.pool.Query(r.Context(),
		`SELECT rule, COUNT(*) AS c FROM (
		   SELECT unnest(matched_rules) AS rule FROM audit_events`+window+`
		 ) t GROUP BY rule ORDER BY c DESC, rule LIMIT 10`, args...); err == nil {
		for rows.Next() {
			var rc ruleCount
			if err := rows.Scan(&rc.Rule, &rc.Count); err == nil {
				topRules = append(topRules, rc)
			}
		}
		rows.Close()
	}

	type ownerCount struct {
		OwnerType string `json:"owner_type"`
		OwnerID   int64  `json:"owner_id"`
		OwnerName string `json:"owner_name"`
		Count     int    `json:"count"`
	}
	topOwners := []ownerCount{}
	if rows, err := s.pool.Query(r.Context(),
		`SELECT owner_type, owner_id, COUNT(*) AS c FROM audit_events`+window+`
		 AND owner_type IS NOT NULL GROUP BY owner_type, owner_id ORDER BY c DESC LIMIT 10`, args...); err == nil {
		for rows.Next() {
			var oc ownerCount
			if err := rows.Scan(&oc.OwnerType, &oc.OwnerID, &oc.Count); err == nil {
				topOwners = append(topOwners, oc)
			}
		}
		rows.Close()
	}
	// Resolve owner display names in one batch per type.
	for i := range topOwners {
		if topOwners[i].OwnerType == "team" {
			var name string
			if err := s.pool.QueryRow(r.Context(), `SELECT name FROM teams WHERE id = $1`, topOwners[i].OwnerID).Scan(&name); err == nil {
				topOwners[i].OwnerName = name
			}
		} else {
			var email string
			if err := s.pool.QueryRow(r.Context(), `SELECT email FROM users WHERE id = $1`, topOwners[i].OwnerID).Scan(&email); err == nil {
				topOwners[i].OwnerName = email
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"from":       from.UTC().Format(time.RFC3339),
		"to":         to.UTC().Format(time.RFC3339),
		"total":      total,
		"by_verdict": byVerdict,
		"top_rules":  topRules,
		"top_owners": topOwners,
	})
}

// ── Streaming response masker (used by the proxy, milestone 6) ───────

// sseMasker rewrites SSE `data:` payloads through the response guardrails.
// Events are buffered up to their terminating blank line; `data: [DONE]`
// passes through. A block verdict drops the event and terminates the stream
// (a hardened deviation from the plan's mask-only streaming: a blocked
// response event must not reach the client). A buffer that grows past
// maxBytes without an event boundary is passed through unmasked (fail-open
// on pathological or non-SSE input).
type sseMasker struct {
	engine      *guardrails.Engine
	maxBytes    int
	buffer      []byte
	passthrough bool
	verdict     guardrails.Verdict
	matched     []string
	maskedAny   bool
	terminated  bool
}

func newSSEMasker(engine *guardrails.Engine, maxBytes int) *sseMasker {
	return &sseMasker{engine: engine, maxBytes: maxBytes}
}

func (m *sseMasker) addVerdict(v guardrails.Verdict, kinds []string) {
	if v > m.verdict {
		m.verdict = v
	}
	m.matched = mergeKinds(m.matched, kinds)
}

// feed consumes a chunk and returns the bytes to emit. Once terminated, feed
// returns nil and the caller must stop copying the response body.
func (m *sseMasker) feed(chunk []byte) []byte {
	if m.terminated {
		return nil
	}
	if m.passthrough {
		return chunk
	}
	m.buffer = append(m.buffer, chunk...)
	var out []byte
	for {
		i, n := sseEventBoundary(m.buffer)
		if i < 0 {
			break
		}
		event := m.buffer[:i+n]
		m.buffer = m.buffer[i+n:]
		out = append(out, m.processEvent(event)...)
		if m.terminated {
			m.buffer = nil // drop the buffered remainder
			return out
		}
	}
	if len(m.buffer) > m.maxBytes {
		m.passthrough = true
		out = append(out, m.buffer...)
		m.buffer = nil
	}
	return out
}

// flush processes a trailing event that lacks a terminating blank line.
func (m *sseMasker) flush() []byte {
	if m.terminated || m.passthrough || len(m.buffer) == 0 {
		return nil
	}
	event := m.buffer
	m.buffer = nil
	return m.processEvent(event)
}

// processEvent rewrites the `data:` payload lines of one SSE event. A block
// verdict drops the whole event and terminates the stream.
func (m *sseMasker) processEvent(event []byte) []byte {
	lines := bytes.SplitAfter(event, []byte("\n"))
	var out []byte
	for _, line := range lines {
		content, ending := splitLineEnding(line)
		payload, ok := dataPayload(content)
		if !ok || payload == "[DONE]" {
			out = append(out, line...)
			continue
		}
		verdict, findings, masked := m.engine.InspectResponse([]byte(payload))
		m.addVerdict(verdict, guardrails.KindsOf(findings))
		switch verdict {
		case guardrails.VerdictBlock:
			m.terminated = true
			return nil
		case guardrails.VerdictMask:
			m.maskedAny = true
			out = append(out, "data: "...)
			out = append(out, masked...)
			out = append(out, ending...)
		default:
			out = append(out, line...)
		}
	}
	return out
}

// sseEventBoundary returns the offset and length of the earliest SSE event
// boundary in buf: a blank line in any of the three spec forms (\n\n,
// \r\n\r\n, \r\r). Returns -1 when no complete event is buffered.
func sseEventBoundary(buf []byte) (int, int) {
	best, bestLen := -1, 0
	for _, b := range [][]byte{[]byte("\n\n"), []byte("\r\n\r\n"), []byte("\r\r")} {
		if i := bytes.Index(buf, b); i >= 0 && (best < 0 || i < best) {
			best, bestLen = i, len(b)
		}
	}
	return best, bestLen
}

// splitLineEnding separates a line's content from its \n / \r\n ending.
func splitLineEnding(line []byte) (content, ending []byte) {
	c := line
	e := []byte{}
	if bytes.HasSuffix(c, []byte("\n")) {
		e = []byte("\n")
		c = c[:len(c)-1]
	}
	if bytes.HasSuffix(c, []byte("\r")) {
		e = append([]byte("\r"), e...)
		c = c[:len(c)-1]
	}
	return c, e
}

// dataPayload extracts the payload of a `data:` line (the SSE spec allows
// one optional space after the colon).
func dataPayload(line []byte) (string, bool) {
	if !bytes.HasPrefix(line, []byte("data:")) {
		return "", false
	}
	p := bytes.TrimPrefix(line[5:], []byte(" "))
	return string(p), true
}

// guardrailHeaderValue renders the X-middLLMan-Guardrails header value,
// e.g. "masked(aws_access_key,pii.email)". Empty when there is nothing to
// report.
func guardrailHeaderValue(verdict guardrails.Verdict, kinds []string) string {
	if len(kinds) == 0 {
		return ""
	}
	return fmt.Sprintf("%s(%s)", verdict.String(), strings.Join(kinds, ","))
}
