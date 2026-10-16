package server

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"
)

// v3 M3: posture assessment — docs/plan-v3-enterprise.md milestone 3.
// Read-only admin endpoints gated behind the `posture` license feature.
//
//	GET /api/admin/posture          per-upstream checks + 0-100 score
//	GET /api/admin/posture/coverage OWASP LLM Top 10 -> covering policies matrix
//	GET /api/admin/posture/gaps     actionable gap report

// Posture scoring per upstream: five pass/fail checks worth 20 points each
// (TLS, auth configured, reachable, guardrail-enforced, admin risk assessed),
// minus a risk penalty of risk_score * 0.2 (0-100 -> 0-20 points), clamped to
// 0-100. The overall score is the mean across upstreams (100 when none).

const (
	postureCheckWeight  = 20
	postureRiskPenalty  = 0.2
	postureProbeTimeout = 2 * time.Second
)

type postureChecks struct {
	TLS               bool `json:"tls"`
	AuthConfigured    bool `json:"auth_configured"`
	Reachable         bool `json:"reachable"`
	GuardrailEnforced bool `json:"guardrail_enforced"`
	RiskAssessed      bool `json:"risk_assessed"`
}

type posturePolicyCoverage struct {
	PolicyID       int64  `json:"policy_id"`
	PolicyName     string `json:"policy_name"`
	ScopeType      string `json:"scope_type"`
	EnforcingRules int    `json:"enforcing_rules"`
}

type postureUpstream struct {
	ID               int64                   `json:"id"`
	Name             string                  `json:"name"`
	BaseURL          string                  `json:"base_url"`
	Quarantined      bool                    `json:"quarantined"`
	Checks           postureChecks           `json:"checks"`
	RiskScore        *int                    `json:"risk_score"`
	CoveringPolicies []posturePolicyCoverage `json:"covering_policies"`
	ModelsObserved   int                     `json:"models_observed"`
	Score            int                     `json:"score"`
}

type postureResponse struct {
	Score       int               `json:"score"`
	Upstreams   []postureUpstream `json:"upstreams"`
	GeneratedAt time.Time         `json:"generated_at"`
}

// postureUpstreamRow is the raw upstream record the assessment starts from.
type postureUpstreamRow struct {
	id          int64
	name        string
	baseURL     string
	quarantined bool
	riskScore   *int
}

// assessPosture runs the per-upstream checks (including a concurrent
// reachability probe) and computes scores. Shared by the posture and gaps
// endpoints.
func (s *Server) assessPosture(ctx context.Context) (*postureResponse, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, base_url, quarantined, risk_score FROM upstream_servers ORDER BY id`)
	if err != nil {
		return nil, err
	}
	upstreams := []postureUpstreamRow{}
	for rows.Next() {
		var u postureUpstreamRow
		if err := rows.Scan(&u.id, &u.name, &u.baseURL, &u.quarantined, &u.riskScore); err != nil {
			rows.Close()
			return nil, err
		}
		upstreams = append(upstreams, u)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Reachability probe, concurrent (cap 8 in flight).
	reachable := make([]bool, len(upstreams))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, u := range upstreams {
		wg.Add(1)
		go func(i int, baseURL string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			reachable[i] = probeReachable(baseURL)
		}(i, u.baseURL)
	}
	wg.Wait()

	resp := &postureResponse{Upstreams: []postureUpstream{}, GeneratedAt: time.Now().UTC()}
	total := 0
	for i, u := range upstreams {
		pu := postureUpstream{
			ID:          u.id,
			Name:        u.name,
			BaseURL:     u.baseURL,
			Quarantined: u.quarantined,
			RiskScore:   u.riskScore,
			Checks: postureChecks{
				TLS:          strings.HasPrefix(u.baseURL, "https://"),
				Reachable:    reachable[i],
				RiskAssessed: u.riskScore != nil,
			},
		}
		// Auth configured: an encrypted credential is stored.
		if err := s.pool.QueryRow(ctx,
			`SELECT api_key_encrypted IS NOT NULL FROM upstream_servers WHERE id = $1`, u.id,
		).Scan(&pu.Checks.AuthConfigured); err != nil {
			return nil, err
		}
		// Covering policies: enabled global policies plus enabled policies
		// scoped to this upstream, with their enforcing (block/mask) rules.
		prows, err := s.pool.Query(ctx,
			`SELECT p.id, p.name, p.scope_type,
			        COUNT(r.id) FILTER (WHERE r.action IN ('block', 'mask'))
			 FROM guardrail_policies p
			 LEFT JOIN guardrail_rules r ON r.policy_id = p.id AND r.enabled
			 WHERE p.enabled AND (p.scope_type = 'global' OR (p.scope_type = 'upstream' AND p.scope_id = $1))
			 GROUP BY p.id, p.name, p.scope_type
			 ORDER BY p.priority DESC, p.id`, u.id)
		if err != nil {
			return nil, err
		}
		pu.CoveringPolicies = []posturePolicyCoverage{}
		for prows.Next() {
			var pc posturePolicyCoverage
			if err := prows.Scan(&pc.PolicyID, &pc.PolicyName, &pc.ScopeType, &pc.EnforcingRules); err != nil {
				prows.Close()
				return nil, err
			}
			if pc.EnforcingRules > 0 {
				pu.Checks.GuardrailEnforced = true
			}
			pu.CoveringPolicies = append(pu.CoveringPolicies, pc)
		}
		prows.Close()
		if err := prows.Err(); err != nil {
			return nil, err
		}
		// Observed models (v3 M2 per-model attribution).
		if err := s.pool.QueryRow(ctx,
			`SELECT COUNT(DISTINCT model) FROM usage_events
			 WHERE upstream_server_id = $1 AND model IS NOT NULL`, u.id,
		).Scan(&pu.ModelsObserved); err != nil {
			return nil, err
		}

		base := 0
		if pu.Checks.TLS {
			base += postureCheckWeight
		}
		if pu.Checks.AuthConfigured {
			base += postureCheckWeight
		}
		if pu.Checks.Reachable {
			base += postureCheckWeight
		}
		if pu.Checks.GuardrailEnforced {
			base += postureCheckWeight
		}
		if pu.Checks.RiskAssessed {
			base += postureCheckWeight
		}
		penalty := 0
		if u.riskScore != nil {
			r := *u.riskScore
			if r < 0 {
				r = 0
			}
			if r > 100 {
				r = 100
			}
			penalty = int(float64(r) * postureRiskPenalty)
		}
		pu.Score = base - penalty
		if pu.Score < 0 {
			pu.Score = 0
		}
		if pu.Score > 100 {
			pu.Score = 100
		}
		resp.Upstreams = append(resp.Upstreams, pu)
		total += pu.Score
	}
	if len(resp.Upstreams) > 0 {
		resp.Score = total / len(resp.Upstreams)
	} else {
		resp.Score = 100 // no upstreams, nothing exposed
	}
	return resp, nil
}

// probeReachable reports whether the upstream answers HTTP at all (any
// status code counts; transport errors and timeouts do not).
func probeReachable(baseURL string) bool {
	client := &http.Client{Timeout: postureProbeTimeout}
	resp, err := client.Get(baseURL)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return true
}

// postureOverview serves GET /api/admin/posture.
func (s *Server) postureOverview(w http.ResponseWriter, r *http.Request) {
	resp, err := s.assessPosture(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── OWASP LLM Top 10 coverage matrix ─────────────────────────────────

// owaspCategory maps one OWASP LLM Top 10 (2025) category to the guardrail
// rules and platform evidence that cover it.
type owaspCategory struct {
	ID            string
	Name          string
	Description   string
	NotApplicable bool
	// Rule matching (nil matcher = evidence-only category).
	types   map[string]bool
	targets map[string]bool
}

var owaspLLMTop10 = []owaspCategory{
	{
		ID: "LLM01", Name: "Prompt Injection",
		Description: "Crafted inputs manipulate the model into unauthorized actions or data disclosure.",
		types:       map[string]bool{"injection": true, "custom_regex": true, "keyword": true},
		targets:     map[string]bool{"request": true, "both": true},
	},
	{
		ID: "LLM02", Name: "Sensitive Information Disclosure",
		Description: "The model reveals confidential data (secrets, PII) in its responses or echoes them back.",
		types:       map[string]bool{"secret": true, "pii": true},
		targets:     map[string]bool{"request": true, "response": true, "both": true},
	},
	{
		ID: "LLM03", Name: "Supply Chain",
		Description: "Vulnerable, outdated, or unvetted models and providers in the inference supply chain.",
	},
	{
		ID: "LLM04", Name: "Data and Model Poisoning",
		Description: "Tampered training data or uncontrolled model access impairs model behavior.",
	},
	{
		ID: "LLM05", Name: "Improper Output Handling",
		Description: "Model outputs reach downstream systems without validation, masking, or blocking.",
		types:       map[string]bool{"secret": true, "pii": true, "injection": true, "toxicity": true, "custom_regex": true, "keyword": true},
		targets:     map[string]bool{"response": true, "both": true},
	},
	{
		ID: "LLM06", Name: "Excessive Agency",
		Description: "AI workflows granted too much autonomy: unbounded tokens, unrestricted hours, no spend caps.",
	},
	{
		ID: "LLM07", Name: "System Prompt Leakage",
		Description: "Sensitive system-prompt content disclosed in model responses.",
		types:       map[string]bool{"injection": true, "custom_regex": true, "keyword": true},
		targets:     map[string]bool{"response": true, "both": true},
	},
	{
		ID: "LLM08", Name: "Vector and Embedding Weaknesses",
		Description:   "Weaknesses in vector generation, storage, or retrieval.",
		NotApplicable: true, // middLLMan is a proxy; it runs no vector store
	},
	{
		ID: "LLM09", Name: "Misinformation",
		Description: "The model produces convincing but false or harmful content.",
		types:       map[string]bool{"toxicity": true},
		targets:     map[string]bool{"request": true, "response": true, "both": true},
	},
	{
		ID: "LLM10", Name: "Unbounded Consumption",
		Description: "Uncontrolled inference resource usage: no budgets, rate limits, or concurrency caps.",
	},
}

type postureCoveragePolicy struct {
	PolicyID   int64  `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	ScopeType  string `json:"scope_type"`
	Rules      int    `json:"rules"`
}

type postureCoverageCategory struct {
	ID               string                  `json:"id"`
	Name             string                  `json:"name"`
	Description      string                  `json:"description"`
	NotApplicable    bool                    `json:"not_applicable"`
	Enforced         bool                    `json:"enforced"`
	CoveringPolicies []postureCoveragePolicy `json:"covering_policies"`
	RuleCount        int                     `json:"rule_count"`
	Evidence         map[string]int64        `json:"evidence"`
}

type postureCoverageResponse struct {
	Framework     string                    `json:"framework"`
	Categories    []postureCoverageCategory `json:"categories"`
	CoverageRatio float64                   `json:"coverage_ratio"`
}

// postureRuleRow is one enabled rule inside an enabled policy.
type postureRuleRow struct {
	policyID   int64
	policyName string
	scopeType  string
	ruleType   string
	target     string
	action     string
}

// loadEnabledGuardrailRules returns all enabled rules of enabled policies
// (small table; matched in Go by the posture coverage matrix and the
// compliance report generator).
func (s *Server) loadEnabledGuardrailRules(ctx context.Context) ([]postureRuleRow, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT r.policy_id, p.name, p.scope_type, r.type, r.target, r.action
		 FROM guardrail_rules r
		 JOIN guardrail_policies p ON p.id = r.policy_id
		 WHERE r.enabled AND p.enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := []postureRuleRow{}
	for rows.Next() {
		var ru postureRuleRow
		if err := rows.Scan(&ru.policyID, &ru.policyName, &ru.scopeType, &ru.ruleType, &ru.target, &ru.action); err != nil {
			return nil, err
		}
		rules = append(rules, ru)
	}
	return rules, rows.Err()
}

// matchCategoryRules counts the rules covering an OWASP category and reports
// whether at least one of them enforces (block/mask). Shared by the posture
// coverage matrix and the compliance report generator.
func matchCategoryRules(rules []postureRuleRow, cat owaspCategory) (count int, enforced bool, perPolicy map[int64]postureCoveragePolicy) {
	perPolicy = map[int64]postureCoveragePolicy{}
	for _, ru := range rules {
		if cat.types == nil || !cat.types[ru.ruleType] || !cat.targets[ru.target] {
			continue
		}
		count++
		pc, ok := perPolicy[ru.policyID]
		if !ok {
			pc = postureCoveragePolicy{PolicyID: ru.policyID, PolicyName: ru.policyName, ScopeType: ru.scopeType}
		}
		pc.Rules++
		perPolicy[ru.policyID] = pc
		if ru.action == "block" || ru.action == "mask" {
			enforced = true
		}
	}
	return count, enforced, perPolicy
}

// postureCoverage serves GET /api/admin/posture/coverage.
func (s *Server) postureCoverage(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()

	// All enabled rules of enabled policies (small table; matched in Go).
	rules, err := s.loadEnabledGuardrailRules(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Platform evidence counts.
	var blocked30d, upstreams, upstreamsAssessed, upstreamsQuarantined int64
	var allowlistedKeys, allowlistedTeams, budgets, specs, rlKeys, rlTeams int64
	queries := []struct {
		sql string
		dst *int64
	}{
		{`SELECT COUNT(*) FROM audit_events WHERE verdict = 'blocked' AND created_at > now() - interval '30 days'`, &blocked30d},
		{`SELECT COUNT(*) FROM upstream_servers`, &upstreams},
		{`SELECT COUNT(*) FROM upstream_servers WHERE risk_score IS NOT NULL`, &upstreamsAssessed},
		{`SELECT COUNT(*) FROM upstream_servers WHERE quarantined`, &upstreamsQuarantined},
		{`SELECT COUNT(*) FROM virtual_keys WHERE model_allowlist IS NOT NULL AND array_length(model_allowlist, 1) > 0`, &allowlistedKeys},
		{`SELECT COUNT(*) FROM teams WHERE model_allowlist IS NOT NULL AND array_length(model_allowlist, 1) > 0`, &allowlistedTeams},
		{`SELECT COUNT(*) FROM budgets`, &budgets},
		{`SELECT COUNT(*) FROM behavioral_specs`, &specs},
		{`SELECT COUNT(*) FROM virtual_keys WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, &rlKeys},
		{`SELECT COUNT(*) FROM teams WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, &rlTeams},
	}
	for _, q := range queries {
		if err := s.pool.QueryRow(ctx, q.sql).Scan(q.dst); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}

	resp := postureCoverageResponse{Framework: "owasp_llm_top10", Categories: []postureCoverageCategory{}}
	enforced, applicable := 0, 0
	for _, cat := range owaspLLMTop10 {
		c := postureCoverageCategory{
			ID:               cat.ID,
			Name:             cat.Name,
			Description:      cat.Description,
			NotApplicable:    cat.NotApplicable,
			CoveringPolicies: []postureCoveragePolicy{},
			Evidence:         map[string]int64{"blocked_events_30d": blocked30d},
		}
		if cat.NotApplicable {
			resp.Categories = append(resp.Categories, c)
			continue
		}
		applicable++

		if cat.types != nil {
			// Rule-based coverage.
			count, enforced, perPolicy := matchCategoryRules(rules, cat)
			c.RuleCount = count
			c.Enforced = enforced
			for _, pc := range perPolicy {
				c.CoveringPolicies = append(c.CoveringPolicies, pc)
			}
			c.Evidence["matching_rules"] = int64(c.RuleCount)
		} else {
			// Evidence-only categories.
			switch cat.ID {
			case "LLM03": // supply chain: every upstream risk-assessed, none quarantined
				c.Evidence["upstreams"] = upstreams
				c.Evidence["upstreams_assessed"] = upstreamsAssessed
				c.Evidence["upstreams_quarantined"] = upstreamsQuarantined
				c.Enforced = upstreams > 0 && upstreamsAssessed == upstreams && upstreamsQuarantined == 0
			case "LLM04": // poisoning: model allowlists constrain what runs
				c.Evidence["allowlisted_keys"] = allowlistedKeys
				c.Evidence["allowlisted_teams"] = allowlistedTeams
				c.Enforced = allowlistedKeys+allowlistedTeams > 0
			case "LLM06": // excessive agency: behavioral specs + budgets bound the workflow
				c.Evidence["behavioral_specs"] = specs
				c.Evidence["budgets"] = budgets
				c.Enforced = specs+budgets > 0
			case "LLM10": // unbounded consumption: budgets + rate limits
				c.Evidence["budgets"] = budgets
				c.Evidence["rate_limited_keys"] = rlKeys
				c.Evidence["rate_limited_teams"] = rlTeams
				c.Enforced = budgets+rlKeys+rlTeams > 0
			}
		}
		if c.Enforced {
			enforced++
		}
		resp.Categories = append(resp.Categories, c)
	}
	if applicable > 0 {
		resp.CoverageRatio = float64(enforced) / float64(applicable)
	}
	writeJSON(w, http.StatusOK, resp)
}

// ── Gap report ───────────────────────────────────────────────────────

type postureGap struct {
	Severity       string `json:"severity"` // high | medium | low
	Category       string `json:"category"`
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
}

type postureGapsResponse struct {
	Score int          `json:"score"`
	Gaps  []postureGap `json:"gaps"`
}

// postureGaps serves GET /api/admin/posture/gaps.
func (s *Server) postureGaps(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	assessment, err := s.assessPosture(ctx)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	gaps := []postureGap{}

	if len(assessment.Upstreams) == 0 {
		gaps = append(gaps, postureGap{
			Severity: "low", Category: "platform",
			Title:          "No upstreams configured",
			Detail:         "The gateway has no upstream servers; nothing is proxied yet.",
			Recommendation: "Add an upstream server to start routing traffic.",
		})
	}
	for _, u := range assessment.Upstreams {
		if !u.Checks.TLS {
			gaps = append(gaps, postureGap{
				Severity: "high", Category: "upstream",
				Title:          "Upstream " + u.Name + " is not TLS-protected",
				Detail:         "Traffic to " + u.BaseURL + " travels in cleartext (http://).",
				Recommendation: "Switch the upstream base URL to https://.",
			})
		}
		if !u.Checks.AuthConfigured {
			gaps = append(gaps, postureGap{
				Severity: "medium", Category: "upstream",
				Title:          "Upstream " + u.Name + " has no credential configured",
				Detail:         "No API key is stored for this upstream.",
				Recommendation: "Add the provider API key (leave empty only for keyless local servers).",
			})
		}
		if !u.Checks.Reachable {
			gaps = append(gaps, postureGap{
				Severity: "medium", Category: "upstream",
				Title:          "Upstream " + u.Name + " is unreachable",
				Detail:         "The posture probe got no HTTP response from " + u.BaseURL + ".",
				Recommendation: "Check the base URL, network egress, and provider status.",
			})
		}
		if u.Quarantined {
			gaps = append(gaps, postureGap{
				Severity: "high", Category: "upstream",
				Title:          "Upstream " + u.Name + " is quarantined",
				Detail:         "All traffic to this upstream is rejected with 503.",
				Recommendation: "Review the upstream's risk notes and lift quarantine when resolved.",
			})
		}
		if !u.Checks.RiskAssessed {
			gaps = append(gaps, postureGap{
				Severity: "low", Category: "LLM03",
				Title:          "Upstream " + u.Name + " has no risk assessment",
				Detail:         "risk_score is unset, so supply-chain vetting is incomplete.",
				Recommendation: "Assess the upstream on the Providers page and set a risk score.",
			})
		} else if *u.RiskScore >= 70 {
			gaps = append(gaps, postureGap{
				Severity: "high", Category: "LLM03",
				Title:          "Upstream " + u.Name + " has a high risk score",
				Detail:         "Admin-assessed risk score is high; consider quarantine or guardrails.",
				Recommendation: "Add enforcing guardrail policies scoped to this upstream.",
			})
		}
		if !u.Checks.GuardrailEnforced {
			gaps = append(gaps, postureGap{
				Severity: "high", Category: "LLM01",
				Title:          "Upstream " + u.Name + " has no enforcing guardrail policy",
				Detail:         "No enabled policy with block/mask rules covers this upstream.",
				Recommendation: "Create a guardrail policy with at least one block or mask rule.",
			})
		}
	}

	// Rule-based OWASP categories without enforcement.
	enforcedRules := map[string]bool{}
	rows, err := s.pool.Query(ctx,
		`SELECT DISTINCT r.type, r.target FROM guardrail_rules r
		 JOIN guardrail_policies p ON p.id = r.policy_id
		 WHERE r.enabled AND p.enabled AND r.action IN ('block', 'mask')`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	for rows.Next() {
		var typ, target string
		if err := rows.Scan(&typ, &target); err != nil {
			rows.Close()
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		enforcedRules[typ+"/"+target] = true
	}
	rows.Close()
	hasEnforcing := func(types, targets map[string]bool) bool {
		for t := range types {
			for _, target := range []string{"request", "response", "both"} {
				if targets[target] && enforcedRules[t+"/"+target] {
					return true
				}
			}
		}
		return false
	}
	for _, cat := range owaspLLMTop10 {
		if cat.NotApplicable || cat.types == nil {
			continue
		}
		if !hasEnforcing(cat.types, cat.targets) {
			gaps = append(gaps, postureGap{
				Severity: "medium", Category: cat.ID,
				Title:          cat.Name + " is not enforced",
				Detail:         "No enabled guardrail rule with a block/mask action covers " + cat.ID + " (" + cat.Name + ").",
				Recommendation: "Add an enforcing guardrail policy mapped to " + cat.ID + " (see the coverage matrix).",
			})
		}
	}

	// Unbounded consumption (LLM10): no budgets and no rate limits anywhere.
	var budgets, rlKeys, rlTeams int64
	for _, q := range []struct {
		sql string
		dst *int64
	}{
		{`SELECT COUNT(*) FROM budgets`, &budgets},
		{`SELECT COUNT(*) FROM virtual_keys WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, &rlKeys},
		{`SELECT COUNT(*) FROM teams WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, &rlTeams},
	} {
		if err := s.pool.QueryRow(ctx, q.sql).Scan(q.dst); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}
	if budgets+rlKeys+rlTeams == 0 {
		gaps = append(gaps, postureGap{
			Severity: "medium", Category: "LLM10",
			Title:          "Unbounded consumption: no budgets or rate limits",
			Detail:         "No token budgets and no RPM/TPM limits are configured on any key or team.",
			Recommendation: "Set budgets and rate limits to bound inference spend and abuse.",
		})
	}

	// Excessive agency (LLM06): no behavioral specs and no budgets.
	var specs int64
	if err := s.pool.QueryRow(ctx, `SELECT COUNT(*) FROM behavioral_specs`).Scan(&specs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if specs+budgets == 0 {
		gaps = append(gaps, postureGap{
			Severity: "low", Category: "LLM06",
			Title:          "No behavioral specifications",
			Detail:         "No team/key has max-tokens or allowed-hours constraints.",
			Recommendation: "Add behavioral specs (enterprise) to bound AI workflows.",
		})
	}

	writeJSON(w, http.StatusOK, postureGapsResponse{Score: assessment.Score, Gaps: gaps})
}
