package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/romansch-hub/middLLMan/internal/crypto"
	"github.com/romansch-hub/middLLMan/internal/guardrails"
)

// v3 M5: natural-language policies + behavioral specifications —
// docs/plan-v3-enterprise.md milestone 5. Writes are operator-role,
// gated behind the `nl_policies` license feature.
//
//	POST /api/admin/policies/compile     NL text + scope -> compiled rule preview (judge model); save=true persists
//	GET  /api/admin/behavioral-specs     list specs (team/key scope names resolved)
//	POST /api/admin/behavioral-specs     upsert (full replace) a team/key spec
//	PATCH /api/admin/behavioral-specs/:id  partial update (nil = unchanged)
//
// The judge model runs only at authoring time (admin endpoint), never in the
// proxy hot path; the compiled v2 rules — not the judge — enforce at runtime.
// Behavioral specs are enforced in the proxy right after the v2 model
// allowlist: max_tokens_per_request -> 413, outside the allowed-hours
// window -> 403, both audited. A key spec wins over its team's spec.

const nlJudgeTimeout = 30 * time.Second

// ── NL policy compilation ────────────────────────────────────────────

type nlCompileRequest struct {
	Text            string `json:"text"`
	ScopeType       string `json:"scope_type"`
	ScopeID         *int64 `json:"scope_id"`
	JudgeUpstreamID int64  `json:"judge_upstream_id"`
	JudgeModel      string `json:"judge_model"`
	Name            string `json:"name"`
	Priority        *int   `json:"priority"`
	Save            bool   `json:"save"`
}

type nlInvalidRule struct {
	Rule  guardrailRuleRequest `json:"rule"`
	Error string               `json:"error"`
}

type nlCompileResponse struct {
	Rules      []guardrailRuleRequest `json:"rules"`
	Invalid    []nlInvalidRule        `json:"invalid"`
	Raw        string                 `json:"raw"`
	JudgeModel string                 `json:"judge_model"`
	PolicyID   int64                  `json:"policy_id,omitempty"`
}

// compileNLPolicy serves POST /api/admin/policies/compile.
func (s *Server) compileNLPolicy(w http.ResponseWriter, r *http.Request) {
	var req nlCompileRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	text := strings.TrimSpace(req.Text)
	if text == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "text is required"})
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
	if req.JudgeUpstreamID == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "judge_upstream_id is required"})
		return
	}
	judgeModel := strings.TrimSpace(req.JudgeModel)
	if judgeModel == "" {
		judgeModel = "middllman-judge"
	}

	// Load + decrypt the judge upstream.
	var baseURL string
	var apiKeyEnc *string
	if err := s.pool.QueryRow(r.Context(),
		`SELECT base_url, api_key_encrypted FROM upstream_servers WHERE id = $1`, req.JudgeUpstreamID,
	).Scan(&baseURL, &apiKeyEnc); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "judge upstream not found"})
		return
	}
	var apiKey string
	if apiKeyEnc != nil {
		key, err := crypto.Decrypt(s.cfg.EncryptionKey, *apiKeyEnc)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		apiKey = key
	}

	raw, err := s.callJudgeModel(r.Context(), baseURL, apiKey, judgeModel, text)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "judge model call failed: " + err.Error()})
		return
	}

	// Parse + validate the compiled rules.
	rawRules, err := extractJSONArray(raw)
	if err != nil {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]string{
			"error": "judge response did not contain a JSON rule array",
			"raw":   truncateString(raw, 2000),
		})
		return
	}
	resp := nlCompileResponse{Rules: []guardrailRuleRequest{}, Invalid: []nlInvalidRule{}, Raw: raw, JudgeModel: judgeModel}
	compiled := make([]guardrails.Rule, 0, len(rawRules))
	for i, rawRule := range rawRules {
		var rr guardrailRuleRequest
		if err := json.Unmarshal(rawRule, &rr); err != nil {
			resp.Invalid = append(resp.Invalid, nlInvalidRule{Rule: rr, Error: "invalid JSON: " + err.Error()})
			continue
		}
		rule := ruleFromRequest(rr, int64(i+1))
		if err := validateGuardrailRule(rule); err != nil {
			resp.Invalid = append(resp.Invalid, nlInvalidRule{Rule: rr, Error: err.Error()})
			continue
		}
		resp.Rules = append(resp.Rules, rr)
		compiled = append(compiled, rule)
	}
	if len(resp.Rules) == 0 {
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{
			"error":   "judge produced no valid rules",
			"invalid": resp.Invalid,
			"raw":     truncateString(raw, 2000),
		})
		return
	}

	if !req.Save {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	if len(resp.Invalid) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   "refusing to save: the judge produced invalid rules (fix the policy text or edit the preview)",
			"invalid": resp.Invalid,
		})
		return
	}

	// Persist: policy + rules in one transaction (same shape as the v2
	// create-policy endpoint).
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "NL: " + truncateString(text, 60)
	}
	priority := 0
	if req.Priority != nil {
		priority = *req.Priority
	}
	tx, err := s.pool.Begin(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer tx.Rollback(r.Context())
	var policyID int64
	err = tx.QueryRow(r.Context(),
		`INSERT INTO guardrail_policies (name, scope_type, scope_id, enabled, priority)
		 VALUES ($1, $2, $3, true, $4) RETURNING id`,
		name, req.ScopeType, req.ScopeID, priority,
	).Scan(&policyID)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a policy with this name already exists in this scope"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for _, rule := range compiled {
		_, err = tx.Exec(r.Context(),
			`INSERT INTO guardrail_rules (policy_id, type, kind, pattern, target, action, mask_with, enabled)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			policyID, rule.Type, nullStr(rule.Kind), nullStr(rule.Pattern), rule.Target, rule.Action,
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
	resp.PolicyID = policyID
	writeJSON(w, http.StatusCreated, resp)
}

// callJudgeModel asks the judge upstream to compile a policy. Returns the
// raw assistant text.
func (s *Server) callJudgeModel(ctx context.Context, baseURL, apiKey, model, policyText string) (string, error) {
	kinds := guardrails.Kinds()
	catalogJSON, _ := json.Marshal(kinds)
	system := `You are a guardrail policy compiler for middLLMan, an LLM gateway.
Compile the user's natural-language policy into a JSON array of guardrail rules.

Rule schema (one object per rule):
  {"type": "...", "kind": "...", "pattern": "...", "target": "...", "action": "...", "mask_with": "..."}

- type: one of "secret", "pii", "injection", "toxicity" (built-in detectors; "kind" required, pick from the catalog below),
  or "custom_regex" / "keyword" (custom matchers; "pattern" required, "kind" omitted).
- target: "request", "response", or "both" (default "both").
- action: "block", "mask", "warn", or "log" (default "log"). Use "mask" for PII/secrets so traffic continues redacted; use "block" for prompt injection.
- mask_with: replacement text for "mask" actions (default "[REDACTED]").

Detector catalog: ` + string(catalogJSON) + `

Rules:
1. Reply with ONLY the JSON array — no prose, no markdown fences, no explanation.
2. Prefer the narrowest rules that enforce the policy (built-in kinds over custom regexes).
3. At most 6 rules.
4. If the policy cannot be expressed, reply with an empty array [].`

	body := fmt.Sprintf(`{"model":%q,"temperature":0,"max_tokens":1024,"messages":[
		{"role":"system","content":%s},
		{"role":"user","content":%s}
	]}`, model, mustJSONString(system), mustJSONString(policyText))

	cctx, cancel := context.WithTimeout(ctx, nlJudgeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost,
		strings.TrimRight(baseURL, "/")+"/v1/chat/completions", strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+apiKey)
	}
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 1<<18))
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("judge upstream returned %d", resp.StatusCode)
	}
	return extractChatContent(respBody), nil
}

// extractJSONArray pulls the first JSON array out of a judge response,
// tolerating markdown code fences and surrounding prose.
func extractJSONArray(s string) ([]json.RawMessage, error) {
	t := strings.TrimSpace(s)
	// Strip a markdown code fence when present.
	if i := strings.Index(t, "```"); i >= 0 {
		rest := t[i+3:]
		if j := strings.Index(rest, "```"); j >= 0 {
			rest = rest[:j]
		}
		// Drop a language tag on the opening fence (e.g. ```json).
		if k := strings.IndexAny(rest, "\r\n"); k >= 0 {
			rest = rest[k:]
		}
		t = rest
	}
	start := strings.Index(t, "[")
	end := strings.LastIndex(t, "]")
	if start < 0 || end <= start {
		return nil, errors.New("no JSON array found")
	}
	var arr []json.RawMessage
	if err := json.Unmarshal([]byte(t[start:end+1]), &arr); err != nil {
		return nil, err
	}
	return arr, nil
}

// ── Behavioral specifications ────────────────────────────────────────

type behavioralSpec struct {
	ID                  int64     `json:"id"`
	ScopeType           string    `json:"scope_type"`
	ScopeID             int64     `json:"scope_id"`
	ScopeName           string    `json:"scope_name,omitempty"`
	MaxTokensPerRequest *int64    `json:"max_tokens_per_request"`
	AllowedFromHour     *int      `json:"allowed_from_hour"`
	AllowedToHour       *int      `json:"allowed_to_hour"`
	CreatedAt           time.Time `json:"created_at"`
}

type behavioralSpecRequest struct {
	ScopeType           string `json:"scope_type"`
	ScopeID             int64  `json:"scope_id"`
	MaxTokensPerRequest *int64 `json:"max_tokens_per_request"`
	AllowedFromHour     *int   `json:"allowed_from_hour"`
	AllowedToHour       *int   `json:"allowed_to_hour"`
}

func validateBehavioralSpecFields(maxTokens *int64, fromHour, toHour *int) error {
	if maxTokens != nil && *maxTokens <= 0 {
		return errors.New("max_tokens_per_request must be positive")
	}
	for _, h := range []*int{fromHour, toHour} {
		if h != nil && (*h < 0 || *h > 23) {
			return errors.New("allowed hours must be between 0 and 23")
		}
	}
	if fromHour != nil && toHour != nil && *fromHour == *toHour {
		return errors.New("allowed_from_hour and allowed_to_hour must differ (the window wraps midnight when from > to)")
	}
	return nil
}

// validateSpecScope checks the (scope_type, scope_id) target exists.
func (s *Server) validateSpecScope(ctx context.Context, scopeType string, scopeID int64) error {
	switch scopeType {
	case "team":
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM teams WHERE id = $1)`, scopeID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("team %d not found", scopeID)
		}
	case "key":
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM virtual_keys WHERE id = $1)`, scopeID).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return fmt.Errorf("key %d not found", scopeID)
		}
	default:
		return errors.New("scope_type must be 'team' or 'key'")
	}
	return nil
}

func scanBehavioralSpec(row interface{ Scan(...any) error }) (behavioralSpec, error) {
	var sp behavioralSpec
	var name *string
	err := row.Scan(&sp.ID, &sp.ScopeType, &sp.ScopeID, &sp.MaxTokensPerRequest,
		&sp.AllowedFromHour, &sp.AllowedToHour, &sp.CreatedAt, &name)
	if err == nil && name != nil {
		sp.ScopeName = *name
	}
	return sp, err
}

const behavioralSpecColumns = `s.id, s.scope_type, s.scope_id, s.max_tokens_per_request,
	s.allowed_from_hour, s.allowed_to_hour, s.created_at,
	CASE WHEN s.scope_type = 'team' THEN t.name ELSE k.label END`

// loadBehavioralSpec loads one spec by id with its scope name resolved.
func (s *Server) loadBehavioralSpec(ctx context.Context, id int64) (behavioralSpec, error) {
	return scanBehavioralSpec(s.pool.QueryRow(ctx,
		`SELECT `+behavioralSpecColumns+`
		 FROM behavioral_specs s
		 LEFT JOIN teams t ON s.scope_type = 'team' AND t.id = s.scope_id
		 LEFT JOIN virtual_keys k ON s.scope_type = 'key' AND k.id = s.scope_id
		 WHERE s.id = $1`, id))
}

// listBehavioralSpecs serves GET /api/admin/behavioral-specs.
func (s *Server) listBehavioralSpecs(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+behavioralSpecColumns+`
		 FROM behavioral_specs s
		 LEFT JOIN teams t ON s.scope_type = 'team' AND t.id = s.scope_id
		 LEFT JOIN virtual_keys k ON s.scope_type = 'key' AND k.id = s.scope_id
		 ORDER BY s.scope_type, s.scope_id`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	specs := []behavioralSpec{}
	for rows.Next() {
		sp, err := scanBehavioralSpec(rows)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		specs = append(specs, sp)
	}
	writeJSON(w, http.StatusOK, specs)
}

// upsertBehavioralSpec serves POST /api/admin/behavioral-specs (full replace
// of the spec for the scope; POST with null fields clears them).
func (s *Server) upsertBehavioralSpec(w http.ResponseWriter, r *http.Request) {
	var req behavioralSpecRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := s.validateSpecScope(r.Context(), req.ScopeType, req.ScopeID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateBehavioralSpecFields(req.MaxTokensPerRequest, req.AllowedFromHour, req.AllowedToHour); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	var id int64
	err := s.pool.QueryRow(r.Context(),
		`INSERT INTO behavioral_specs (scope_type, scope_id, max_tokens_per_request, allowed_from_hour, allowed_to_hour)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (scope_type, scope_id) DO UPDATE SET
		   max_tokens_per_request = EXCLUDED.max_tokens_per_request,
		   allowed_from_hour = EXCLUDED.allowed_from_hour,
		   allowed_to_hour = EXCLUDED.allowed_to_hour
		 RETURNING id`,
		req.ScopeType, req.ScopeID, req.MaxTokensPerRequest, req.AllowedFromHour, req.AllowedToHour,
	).Scan(&id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	sp, err := s.loadBehavioralSpec(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, sp)
}

// updateBehavioralSpec serves PATCH /api/admin/behavioral-specs/:id (partial
// update; nil fields are unchanged).
func (s *Server) updateBehavioralSpec(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	var req behavioralSpecRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// Load the current row, then apply the non-nil fields.
	current, err := s.loadBehavioralSpec(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "spec not found"})
		return
	}
	maxTokens, fromHour, toHour := current.MaxTokensPerRequest, current.AllowedFromHour, current.AllowedToHour
	scopeType, scopeID := current.ScopeType, current.ScopeID
	if req.MaxTokensPerRequest != nil {
		maxTokens = req.MaxTokensPerRequest
	}
	if req.AllowedFromHour != nil {
		fromHour = req.AllowedFromHour
	}
	if req.AllowedToHour != nil {
		toHour = req.AllowedToHour
	}
	if req.ScopeType != "" || req.ScopeID != 0 {
		st, sid := scopeType, scopeID
		if req.ScopeType != "" {
			st = req.ScopeType
		}
		if req.ScopeID != 0 {
			sid = req.ScopeID
		}
		if err := s.validateSpecScope(r.Context(), st, sid); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		scopeType, scopeID = st, sid
	}
	if err := validateBehavioralSpecFields(maxTokens, fromHour, toHour); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	tag, err := s.pool.Exec(r.Context(),
		`UPDATE behavioral_specs SET scope_type = $1, scope_id = $2,
		   max_tokens_per_request = $3, allowed_from_hour = $4, allowed_to_hour = $5
		 WHERE id = $6`,
		scopeType, scopeID, maxTokens, fromHour, toHour, id)
	if err != nil {
		if isUniqueViolation(err) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a spec already exists for this scope"})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if tag.RowsAffected() == 0 {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "spec not found"})
		return
	}
	sp, err := s.loadBehavioralSpec(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, sp)
}

// behavioralSpecCheck enforces the behavioral spec for a key/team pair: the
// key's spec wins over the team's. Returns reject=true with the HTTP status,
// audit kind, and message on the first violation. A missing spec (or a DB
// error — fail open, consistent with the guardrails default) allows.
func (s *Server) behavioralSpecCheck(ctx context.Context, keyID, teamID int64, reqBody []byte) (status int, kind, msg string, reject bool) {
	var (
		maxTokens *int64
		fromHour  *int
		toHour    *int
	)
	err := s.pool.QueryRow(ctx,
		`SELECT max_tokens_per_request, allowed_from_hour, allowed_to_hour
		 FROM behavioral_specs WHERE scope_type = 'key' AND scope_id = $1`, keyID,
	).Scan(&maxTokens, &fromHour, &toHour)
	if err != nil {
		err = s.pool.QueryRow(ctx,
			`SELECT max_tokens_per_request, allowed_from_hour, allowed_to_hour
			 FROM behavioral_specs WHERE scope_type = 'team' AND scope_id = $1`, teamID,
		).Scan(&maxTokens, &fromHour, &toHour)
	}
	if err != nil {
		if err.Error() != "no rows in result set" {
			log.Printf("behavioral spec: lookup failed, failing open: %v", err)
		}
		return 0, "", "", false
	}
	if maxTokens != nil {
		if mt := extractMaxTokens(reqBody); mt > *maxTokens {
			return http.StatusRequestEntityTooLarge, "behavioral_spec_max_tokens",
				fmt.Sprintf("max_tokens %d exceeds the per-request limit %d", mt, *maxTokens), true
		}
	}
	if fromHour != nil && toHour != nil {
		h := time.Now().Hour()
		allowed := false
		if *fromHour <= *toHour {
			allowed = h >= *fromHour && h <= *toHour
		} else {
			allowed = h >= *fromHour || h <= *toHour // window wraps midnight
		}
		if !allowed {
			return http.StatusForbidden, "behavioral_spec_hours",
				fmt.Sprintf("requests are only allowed between %02d:00 and %02d:00 (current hour %02d)", *fromHour, *toHour, h), true
		}
	}
	return 0, "", "", false
}

// extractMaxTokens returns the effective requested completion-token cap from
// a chat-completions body (max_tokens or max_completion_tokens; 0 when the
// request sets no cap).
func extractMaxTokens(body []byte) int64 {
	var req struct {
		MaxTokens           *int64 `json:"max_tokens"`
		MaxCompletionTokens *int64 `json:"max_completion_tokens"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return 0
	}
	var m int64
	if req.MaxTokens != nil {
		m = *req.MaxTokens
	}
	if req.MaxCompletionTokens != nil && *req.MaxCompletionTokens > m {
		m = *req.MaxCompletionTokens
	}
	return m
}
