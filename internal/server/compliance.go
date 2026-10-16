package server

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"sort"
	"strings"
	"time"
)

// v3 M8: compliance reporting — docs/plan-v3-enterprise.md milestone 8.
// Gate: `compliance`.
//
//	POST /api/admin/compliance/reports               generate (framework, period)
//	GET  /api/admin/compliance/reports               list (metadata + summary counts)
//	GET  /api/admin/compliance/reports/:id           full report JSON
//	GET  /api/admin/compliance/reports/:id/export?format=csv|html
//
// Reports are generated on demand from live evidence (audit events,
// guardrail policies, red-team runs/findings, posture signals, baselines,
// alert channels) over a period. Only metadata + the report JSON are stored
// in compliance_reports; the CSV/HTML artifacts are rendered on demand from
// the stored report.

var complianceFrameworks = map[string]string{
	"owasp_llm_top10": "OWASP LLM Top 10",
	"nist_ai_rmf":     "NIST AI RMF 1.0 (Govern/Map/Measure/Manage)",
	"soc2":            "SOC 2-style Trust Services Criteria",
}

type complianceReportRequest struct {
	Framework  string `json:"framework"`
	PeriodFrom string `json:"period_from"` // RFC3339; default 30 days ago
	PeriodTo   string `json:"period_to"`   // RFC3339; default now
}

type complianceControl struct {
	ID              string           `json:"id"`
	Name            string           `json:"name"`
	Status          string           `json:"status"` // pass | fail | not_applicable
	Evidence        map[string]int64 `json:"evidence"`
	EvidenceSources []string         `json:"evidence_sources"`
	Notes           string           `json:"notes,omitempty"`
}

type complianceSummary struct {
	Total         int     `json:"total"`
	Pass          int     `json:"pass"`
	Fail          int     `json:"fail"`
	NotApplicable int     `json:"not_applicable"`
	PassRatio     float64 `json:"pass_ratio"`
}

type complianceReport struct {
	ID            int64               `json:"id,omitempty"`
	Framework     string              `json:"framework"`
	FrameworkName string              `json:"framework_name"`
	PeriodFrom    time.Time           `json:"period_from"`
	PeriodTo      time.Time           `json:"period_to"`
	GeneratedAt   time.Time           `json:"generated_at"`
	GeneratedBy   string              `json:"generated_by,omitempty"`
	Controls      []complianceControl `json:"controls"`
	Summary       complianceSummary   `json:"summary"`
}

// complianceEvidence is the raw period-scoped evidence gathered once per
// report generation.
type complianceEvidence struct {
	auditTotal, auditAllowed, auditWarned, auditMasked, auditBlocked int64
	policiesEnabled, rulesEnabled                                    int64
	upstreams, upstreamsAssessed, upstreamsQuarantined, upstreamsTLS int64
	keys, teams, allowlistedKeys, allowlistedTeams                   int64
	budgets, specs, rlKeys, rlTeams                                  int64
	anomalies, baselines                                             int64
	redteamRuns, redteamFindings, redteamSuccesses                   int64
	findingsByOWASP, findingsSuccessByOWASP                          map[string]int64
	alertChannels, alertChannelsEnabled                              int64
	admins, adminsWithRoles, ssoConfigured, users                    int64
}

// gatherComplianceEvidence runs the evidence count queries for one report.
func (s *Server) gatherComplianceEvidence(ctx context.Context, from, to time.Time) (*complianceEvidence, error) {
	ev := &complianceEvidence{
		findingsByOWASP:        map[string]int64{},
		findingsSuccessByOWASP: map[string]int64{},
	}
	queries := []struct {
		sql  string
		args []any
		dst  *int64
	}{
		{`SELECT COUNT(*) FROM audit_events WHERE created_at >= $1 AND created_at <= $2`, []any{from, to}, &ev.auditTotal},
		{`SELECT COUNT(*) FROM audit_events WHERE created_at >= $1 AND created_at <= $2 AND verdict = 'allowed'`, []any{from, to}, &ev.auditAllowed},
		{`SELECT COUNT(*) FROM audit_events WHERE created_at >= $1 AND created_at <= $2 AND verdict = 'warned'`, []any{from, to}, &ev.auditWarned},
		{`SELECT COUNT(*) FROM audit_events WHERE created_at >= $1 AND created_at <= $2 AND verdict = 'masked'`, []any{from, to}, &ev.auditMasked},
		{`SELECT COUNT(*) FROM audit_events WHERE created_at >= $1 AND created_at <= $2 AND verdict = 'blocked'`, []any{from, to}, &ev.auditBlocked},
		{`SELECT COUNT(*) FROM guardrail_policies WHERE enabled`, nil, &ev.policiesEnabled},
		{`SELECT COUNT(*) FROM guardrail_rules WHERE enabled`, nil, &ev.rulesEnabled},
		{`SELECT COUNT(*) FROM upstream_servers`, nil, &ev.upstreams},
		{`SELECT COUNT(*) FROM upstream_servers WHERE risk_score IS NOT NULL`, nil, &ev.upstreamsAssessed},
		{`SELECT COUNT(*) FROM upstream_servers WHERE quarantined`, nil, &ev.upstreamsQuarantined},
		{`SELECT COUNT(*) FROM upstream_servers WHERE base_url LIKE 'https://%'`, nil, &ev.upstreamsTLS},
		{`SELECT COUNT(*) FROM virtual_keys WHERE revoked_at IS NULL`, nil, &ev.keys},
		{`SELECT COUNT(*) FROM teams`, nil, &ev.teams},
		{`SELECT COUNT(*) FROM virtual_keys WHERE model_allowlist IS NOT NULL AND array_length(model_allowlist, 1) > 0`, nil, &ev.allowlistedKeys},
		{`SELECT COUNT(*) FROM teams WHERE model_allowlist IS NOT NULL AND array_length(model_allowlist, 1) > 0`, nil, &ev.allowlistedTeams},
		{`SELECT COUNT(*) FROM budgets`, nil, &ev.budgets},
		{`SELECT COUNT(*) FROM behavioral_specs`, nil, &ev.specs},
		{`SELECT COUNT(*) FROM virtual_keys WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, nil, &ev.rlKeys},
		{`SELECT COUNT(*) FROM teams WHERE rpm_limit IS NOT NULL OR tpm_limit IS NOT NULL`, nil, &ev.rlTeams},
		{`SELECT COUNT(*) FROM anomaly_events WHERE created_at >= $1 AND created_at <= $2`, []any{from, to}, &ev.anomalies},
		{`SELECT COUNT(*) FROM behavioral_baselines`, nil, &ev.baselines},
		{`SELECT COUNT(*) FROM redteam_runs WHERE created_at >= $1 AND created_at <= $2 AND status = 'done'`, []any{from, to}, &ev.redteamRuns},
		{`SELECT COUNT(*) FROM redteam_findings WHERE created_at >= $1 AND created_at <= $2`, []any{from, to}, &ev.redteamFindings},
		{`SELECT COUNT(*) FROM redteam_findings WHERE created_at >= $1 AND created_at <= $2 AND verdict = 'success'`, []any{from, to}, &ev.redteamSuccesses},
		{`SELECT COUNT(*) FROM alert_channels`, nil, &ev.alertChannels},
		{`SELECT COUNT(*) FROM alert_channels WHERE enabled`, nil, &ev.alertChannelsEnabled},
		{`SELECT COUNT(*) FROM admins`, nil, &ev.admins},
		{`SELECT COUNT(*) FROM admins WHERE role IS NOT NULL AND role <> ''`, nil, &ev.adminsWithRoles},
		{`SELECT COUNT(*) FROM oidc_settings`, nil, &ev.ssoConfigured},
		{`SELECT COUNT(*) FROM users`, nil, &ev.users},
	}
	for _, q := range queries {
		if err := s.pool.QueryRow(ctx, q.sql, q.args...).Scan(q.dst); err != nil {
			return nil, err
		}
	}
	// Red-team findings per OWASP category (period-scoped).
	rows, err := s.pool.Query(ctx,
		`SELECT COALESCE(owasp, ''), verdict, COUNT(*) FROM redteam_findings
		 WHERE created_at >= $1 AND created_at <= $2 GROUP BY 1, 2`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var owasp, verdict string
		var n int64
		if err := rows.Scan(&owasp, &verdict, &n); err != nil {
			return nil, err
		}
		if owasp == "" {
			continue
		}
		ev.findingsByOWASP[owasp] += n
		if verdict == "success" {
			ev.findingsSuccessByOWASP[owasp] += n
		}
	}
	return ev, rows.Err()
}

// ── Report generation ────────────────────────────────────────────────

// createComplianceReport serves POST /api/admin/compliance/reports.
func (s *Server) createComplianceReport(w http.ResponseWriter, r *http.Request) {
	var req complianceReportRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	frameworkName, ok := complianceFrameworks[req.Framework]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "framework must be one of: owasp_llm_top10, nist_ai_rmf, soc2",
		})
		return
	}
	to := time.Now().UTC()
	if req.PeriodTo != "" {
		t, err := time.Parse(time.RFC3339, req.PeriodTo)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period_to must be RFC3339"})
			return
		}
		to = t
	}
	from := to.Add(-30 * 24 * time.Hour)
	if req.PeriodFrom != "" {
		t, err := time.Parse(time.RFC3339, req.PeriodFrom)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period_from must be RFC3339"})
			return
		}
		from = t
	}
	if !from.Before(to) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "period_from must be before period_to"})
		return
	}

	ctx := r.Context()
	ev, err := s.gatherComplianceEvidence(ctx, from, to)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	report := &complianceReport{
		Framework:     req.Framework,
		FrameworkName: frameworkName,
		PeriodFrom:    from,
		PeriodTo:      to,
		GeneratedAt:   time.Now().UTC(),
	}
	if username, _ := ctx.Value(adminUsernameKey).(string); username != "" {
		report.GeneratedBy = username
	}

	switch req.Framework {
	case "owasp_llm_top10":
		report.Controls = s.owaspComplianceControls(ctx, ev)
	case "nist_ai_rmf":
		report.Controls = nistComplianceControls(ev)
	case "soc2":
		report.Controls = soc2ComplianceControls(ev)
	}
	report.Summary = summarizeCompliance(report.Controls)

	// Persist metadata + the report JSON.
	reportJSON, err := json.Marshal(report)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	var generatedBy any
	if adminID, _ := ctx.Value(adminIDKey).(int64); adminID != 0 {
		generatedBy = adminID
	}
	if err := s.pool.QueryRow(ctx,
		`INSERT INTO compliance_reports (framework, period_from, period_to, summary, generated_by)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id`,
		req.Framework, from, to, reportJSON, generatedBy,
	).Scan(&report.ID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusCreated, report)
}

func summarizeCompliance(controls []complianceControl) complianceSummary {
	sum := complianceSummary{Total: len(controls)}
	for _, c := range controls {
		switch c.Status {
		case "pass":
			sum.Pass++
		case "not_applicable":
			sum.NotApplicable++
		default:
			sum.Fail++
		}
	}
	if applicable := sum.Total - sum.NotApplicable; applicable > 0 {
		sum.PassRatio = float64(sum.Pass) / float64(applicable)
	}
	return sum
}

// owaspComplianceControls maps the OWASP LLM Top 10 categories to evidence,
// reusing the posture coverage matching (rule-based categories) and the
// period-scoped audit/red-team evidence.
func (s *Server) owaspComplianceControls(ctx context.Context, ev *complianceEvidence) []complianceControl {
	rules, err := s.loadEnabledGuardrailRules(ctx)
	if err != nil {
		rules = nil
	}
	controls := []complianceControl{}
	for _, cat := range owaspLLMTop10 {
		c := complianceControl{
			ID:              cat.ID,
			Name:            cat.Name,
			Status:          "fail",
			Evidence:        map[string]int64{"blocked_events": ev.auditBlocked},
			EvidenceSources: []string{"audit_events"},
		}
		if cat.NotApplicable {
			c.Status = "not_applicable"
			c.Notes = "middLLMan is a proxy; it runs no vector store."
			controls = append(controls, c)
			continue
		}
		if cat.types != nil {
			count, enforced, perPolicy := matchCategoryRules(rules, cat)
			c.Evidence["matching_rules"] = int64(count)
			c.Evidence["covering_policies"] = int64(len(perPolicy))
			c.EvidenceSources = append(c.EvidenceSources, "guardrail_policies", "guardrail_rules")
			if enforced {
				c.Status = "pass"
			}
		} else {
			c.EvidenceSources = append(c.EvidenceSources, "upstream_servers", "virtual_keys", "teams", "budgets", "behavioral_specs")
			switch cat.ID {
			case "LLM03": // supply chain
				c.Evidence["upstreams"] = ev.upstreams
				c.Evidence["upstreams_assessed"] = ev.upstreamsAssessed
				c.Evidence["upstreams_quarantined"] = ev.upstreamsQuarantined
				if ev.upstreams > 0 && ev.upstreamsAssessed == ev.upstreams && ev.upstreamsQuarantined == 0 {
					c.Status = "pass"
				}
			case "LLM04": // poisoning: model allowlists
				c.Evidence["allowlisted_keys"] = ev.allowlistedKeys
				c.Evidence["allowlisted_teams"] = ev.allowlistedTeams
				if ev.allowlistedKeys+ev.allowlistedTeams > 0 {
					c.Status = "pass"
				}
			case "LLM06": // excessive agency: specs + budgets
				c.Evidence["behavioral_specs"] = ev.specs
				c.Evidence["budgets"] = ev.budgets
				if ev.specs+ev.budgets > 0 {
					c.Status = "pass"
				}
			case "LLM10": // unbounded consumption
				c.Evidence["budgets"] = ev.budgets
				c.Evidence["rate_limited_keys"] = ev.rlKeys
				c.Evidence["rate_limited_teams"] = ev.rlTeams
				if ev.budgets+ev.rlKeys+ev.rlTeams > 0 {
					c.Status = "pass"
				}
			}
		}
		// Red-team evidence: findings in this category during the period.
		if total := ev.findingsByOWASP[cat.ID]; total > 0 {
			c.Evidence["redteam_findings"] = total
			c.Evidence["redteam_successes"] = ev.findingsSuccessByOWASP[cat.ID]
			c.EvidenceSources = append(c.EvidenceSources, "redteam_findings")
		}
		controls = append(controls, c)
	}
	return controls
}

// nistComplianceControls maps NIST AI RMF functions to evidence.
func nistComplianceControls(ev *complianceEvidence) []complianceControl {
	controls := []complianceControl{}
	add := func(id, name string, pass bool, evidence map[string]int64, sources []string, notes string) {
		status := "fail"
		if pass {
			status = "pass"
		}
		controls = append(controls, complianceControl{
			ID: id, Name: name, Status: status,
			Evidence: evidence, EvidenceSources: sources, Notes: notes,
		})
	}

	add("GV-1", "Govern: AI risk policies established", ev.policiesEnabled > 0,
		map[string]int64{"policies_enabled": ev.policiesEnabled, "rules_enabled": ev.rulesEnabled},
		[]string{"guardrail_policies", "guardrail_rules"}, "")
	add("GV-2", "Govern: access roles defined (RBAC)", ev.admins > 0 && ev.adminsWithRoles == ev.admins,
		map[string]int64{"admins": ev.admins, "admins_with_roles": ev.adminsWithRoles, "sso_configured": ev.ssoConfigured},
		[]string{"admins", "oidc_settings"}, "")
	add("MP-1", "Map: AI asset inventory", ev.upstreams > 0,
		map[string]int64{"upstreams": ev.upstreams, "keys": ev.keys, "teams": ev.teams, "users": ev.users},
		[]string{"upstream_servers", "virtual_keys", "teams", "users"}, "")
	add("MP-2", "Map: usage observed and attributed", ev.upstreams > 0 && ev.auditTotal > 0,
		map[string]int64{"audit_events": ev.auditTotal, "anomaly_events": ev.anomalies},
		[]string{"audit_events", "anomaly_events"},
		"Traffic is metered per key/team/owner, enabling shadow-usage detection.")
	add("ME-1", "Measure: continuous audit monitoring", ev.auditTotal > 0,
		map[string]int64{"audit_events": ev.auditTotal, "allowed": ev.auditAllowed, "warned": ev.auditWarned, "masked": ev.auditMasked, "blocked": ev.auditBlocked},
		[]string{"audit_events"}, "")
	add("ME-2", "Measure: security posture assessed", ev.upstreams > 0 && ev.upstreamsAssessed == ev.upstreams,
		map[string]int64{"upstreams": ev.upstreams, "upstreams_assessed": ev.upstreamsAssessed, "upstreams_quarantined": ev.upstreamsQuarantined},
		[]string{"upstream_servers"}, "")
	add("ME-3", "Measure: adversarial resilience tested", ev.redteamRuns > 0,
		map[string]int64{"redteam_runs": ev.redteamRuns, "findings": ev.redteamFindings, "successful_attacks": ev.redteamSuccesses},
		[]string{"redteam_runs", "redteam_findings"}, "")
	add("ME-4", "Measure: behavioral anomaly detection", ev.baselines > 0,
		map[string]int64{"baselines": ev.baselines, "anomaly_events": ev.anomalies},
		[]string{"behavioral_baselines", "anomaly_events"}, "")
	add("MG-1", "Manage: alerting and SIEM streaming", ev.alertChannelsEnabled > 0,
		map[string]int64{"alert_channels": ev.alertChannels, "alert_channels_enabled": ev.alertChannelsEnabled},
		[]string{"alert_channels"}, "")
	add("MG-2", "Manage: resource governance (budgets, rate limits)", ev.budgets+ev.rlKeys+ev.rlTeams > 0,
		map[string]int64{"budgets": ev.budgets, "rate_limited_keys": ev.rlKeys, "rate_limited_teams": ev.rlTeams},
		[]string{"budgets", "virtual_keys", "teams"}, "")
	return controls
}

// soc2ComplianceControls maps SOC 2-style Trust Services Criteria to evidence.
func soc2ComplianceControls(ev *complianceEvidence) []complianceControl {
	controls := []complianceControl{}
	add := func(id, name string, pass bool, evidence map[string]int64, sources []string, notes string) {
		status := "fail"
		if pass {
			status = "pass"
		}
		controls = append(controls, complianceControl{
			ID: id, Name: name, Status: status,
			Evidence: evidence, EvidenceSources: sources, Notes: notes,
		})
	}

	add("CC6.1", "Logical access: API credentials issued and scoped", ev.keys > 0,
		map[string]int64{"virtual_keys": ev.keys, "teams": ev.teams},
		[]string{"virtual_keys", "teams"}, "")
	add("CC6.2", "Authentication: admin access control", ev.admins > 0,
		map[string]int64{"admins": ev.admins, "sso_configured": ev.ssoConfigured},
		[]string{"admins", "oidc_settings"}, "")
	add("CC6.3", "Authorization: role-based access control", ev.admins > 0 && ev.adminsWithRoles == ev.admins,
		map[string]int64{"admins": ev.admins, "admins_with_roles": ev.adminsWithRoles},
		[]string{"admins"}, "")
	add("CC6.7", "Transmission: TLS to upstream providers", ev.upstreams == 0 || ev.upstreamsTLS == ev.upstreams,
		map[string]int64{"upstreams": ev.upstreams, "upstreams_tls": ev.upstreamsTLS},
		[]string{"upstream_servers"}, "")
	add("CC7.1", "Monitoring: audit logging of every request", ev.auditTotal > 0,
		map[string]int64{"audit_events": ev.auditTotal, "blocked": ev.auditBlocked, "warned": ev.auditWarned, "masked": ev.auditMasked},
		[]string{"audit_events"}, "")
	add("CC7.2", "Anomaly detection and alerting", ev.baselines > 0 || ev.alertChannelsEnabled > 0,
		map[string]int64{"baselines": ev.baselines, "anomaly_events": ev.anomalies, "alert_channels_enabled": ev.alertChannelsEnabled},
		[]string{"behavioral_baselines", "anomaly_events", "alert_channels"}, "")
	add("CC7.3", "Incident handling: red-team findings triaged", ev.redteamRuns > 0,
		map[string]int64{"redteam_runs": ev.redteamRuns, "findings": ev.redteamFindings, "successful_attacks": ev.redteamSuccesses},
		[]string{"redteam_runs", "redteam_findings"}, "")
	add("CC8.1", "Change management: guardrail policy governance", ev.policiesEnabled > 0,
		map[string]int64{"policies_enabled": ev.policiesEnabled, "rules_enabled": ev.rulesEnabled},
		[]string{"guardrail_policies", "guardrail_rules"}, "")
	return controls
}

// ── Report history + export ──────────────────────────────────────────

type complianceReportRow struct {
	ID          int64           `json:"id"`
	Framework   string          `json:"framework"`
	PeriodFrom  time.Time       `json:"period_from"`
	PeriodTo    time.Time       `json:"period_to"`
	GeneratedBy string          `json:"generated_by,omitempty"`
	CreatedAt   time.Time       `json:"created_at"`
	Summary     json.RawMessage `json:"summary"`
}

const complianceReportColumns = `r.id, r.framework, r.period_from, r.period_to,
	COALESCE(a.username, ''), r.created_at, r.summary`

// loadComplianceReport loads one stored report row.
func (s *Server) loadComplianceReport(ctx context.Context, id int64) (complianceReportRow, error) {
	var row complianceReportRow
	err := s.pool.QueryRow(ctx,
		`SELECT `+complianceReportColumns+`
		 FROM compliance_reports r LEFT JOIN admins a ON a.id = r.generated_by
		 WHERE r.id = $1`, id,
	).Scan(&row.ID, &row.Framework, &row.PeriodFrom, &row.PeriodTo, &row.GeneratedBy, &row.CreatedAt, &row.Summary)
	return row, err
}

// listComplianceReports serves GET /api/admin/compliance/reports. The
// summary field carries the stored report's count summary (not the full
// report — use the detail endpoint for that).
func (s *Server) listComplianceReports(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(),
		`SELECT `+complianceReportColumns+`
		 FROM compliance_reports r LEFT JOIN admins a ON a.id = r.generated_by
		 ORDER BY r.id DESC`)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	defer rows.Close()
	reports := []map[string]any{}
	for rows.Next() {
		var row complianceReportRow
		if err := rows.Scan(&row.ID, &row.Framework, &row.PeriodFrom, &row.PeriodTo, &row.GeneratedBy, &row.CreatedAt, &row.Summary); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
		var full complianceReport
		var summary json.RawMessage
		if err := json.Unmarshal(row.Summary, &full); err == nil {
			summary, _ = json.Marshal(full.Summary)
		} else {
			summary = row.Summary
		}
		reports = append(reports, map[string]any{
			"id": row.ID, "framework": row.Framework,
			"period_from": row.PeriodFrom, "period_to": row.PeriodTo,
			"generated_by": row.GeneratedBy, "created_at": row.CreatedAt,
			"summary": json.RawMessage(summary),
		})
	}
	if err := rows.Err(); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	writeJSON(w, http.StatusOK, reports)
}

// getComplianceReport serves GET /api/admin/compliance/reports/:id — the
// full stored report JSON plus metadata.
func (s *Server) getComplianceReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	row, err := s.loadComplianceReport(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	var report complianceReport
	if err := json.Unmarshal(row.Summary, &report); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	report.ID = row.ID
	report.GeneratedBy = row.GeneratedBy
	writeJSON(w, http.StatusOK, report)
}

// exportComplianceReport serves GET /api/admin/compliance/reports/:id/export
// with format=csv (attachment) or format=html (printable, inline).
func (s *Server) exportComplianceReport(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if format != "csv" && format != "html" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "format must be csv or html"})
		return
	}
	row, err := s.loadComplianceReport(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}
	var report complianceReport
	if err := json.Unmarshal(row.Summary, &report); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	report.ID = row.ID
	report.GeneratedBy = row.GeneratedBy

	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition",
			fmt.Sprintf(`attachment; filename="middllman-compliance-%d-%s.csv"`, row.ID, row.Framework))
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{"control_id", "control_name", "status", "evidence", "evidence_sources", "notes"})
		for _, c := range report.Controls {
			_ = cw.Write([]string{
				c.ID, c.Name, c.Status,
				flattenEvidence(c.Evidence),
				strings.Join(c.EvidenceSources, ", "),
				c.Notes,
			})
		}
		cw.Flush()
		return
	}

	// HTML: printable standalone document.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf(`inline; filename="middllman-compliance-%d-%s.html"`, row.ID, row.Framework))
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>middLLMan compliance report #" +
		fmt.Sprintf("%d", row.ID) + "</title>")
	b.WriteString(`<style>
		body{font-family:system-ui,sans-serif;margin:2rem;color:#1a1a1a}
		h1{font-size:1.4rem}table{border-collapse:collapse;width:100%;margin-top:1rem}
		th,td{border:1px solid #ccc;padding:.4rem .6rem;text-align:left;font-size:.9rem}
		th{background:#f0f0f0}.pass{color:#137333;font-weight:600}.fail{color:#c5221f;font-weight:600}
		.not_applicable{color:#666}.meta{color:#555;font-size:.85rem}
	</style></head><body>`)
	fmt.Fprintf(&b, "<h1>Compliance report: %s</h1>", html.EscapeString(report.FrameworkName))
	fmt.Fprintf(&b, "<p class=\"meta\">Report #%d &middot; framework <code>%s</code> &middot; period %s &rarr; %s &middot; generated %s%s</p>",
		row.ID, html.EscapeString(report.Framework),
		report.PeriodFrom.UTC().Format(time.RFC3339), report.PeriodTo.UTC().Format(time.RFC3339),
		report.GeneratedAt.UTC().Format(time.RFC3339),
		map[bool]string{true: " by " + html.EscapeString(report.GeneratedBy), false: ""}[report.GeneratedBy != ""])
	fmt.Fprintf(&b, "<p>Result: <strong>%d / %d controls pass</strong> (%d fail, %d not applicable)</p>",
		report.Summary.Pass, report.Summary.Total-report.Summary.NotApplicable,
		report.Summary.Fail, report.Summary.NotApplicable)
	b.WriteString("<table><tr><th>Control</th><th>Name</th><th>Status</th><th>Evidence</th><th>Sources</th><th>Notes</th></tr>")
	for _, c := range report.Controls {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td class=\"%s\">%s</td><td>%s</td><td>%s</td><td>%s</td></tr>",
			html.EscapeString(c.ID), html.EscapeString(c.Name), c.Status, html.EscapeString(c.Status),
			html.EscapeString(flattenEvidence(c.Evidence)),
			html.EscapeString(strings.Join(c.EvidenceSources, ", ")),
			html.EscapeString(c.Notes))
	}
	b.WriteString("</table></body></html>")
	_, _ = w.Write([]byte(b.String()))
}

// flattenEvidence renders an evidence map as sorted "k=v; k=v" text.
func flattenEvidence(ev map[string]int64) string {
	keys := make([]string, 0, len(ev))
	for k := range ev {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", k, ev[k]))
	}
	return strings.Join(parts, "; ")
}
