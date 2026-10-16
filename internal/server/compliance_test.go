package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/romansch-hub/middLLMan/internal/db"
)

// seedAuditEvent inserts one audit event with a fixed verdict and timestamp.
func seedAuditEvent(t *testing.T, verdict string, at time.Time) {
	t.Helper()
	ctx := context.Background()
	pool, err := db.Connect(ctx, testDBURL(t))
	if err != nil {
		t.Fatalf("connect test db: %v", err)
	}
	defer pool.Close()
	if _, err := pool.Exec(ctx,
		`INSERT INTO audit_events (owner_type, owner_id, method, path, verdict, created_at)
		 VALUES ('team', 1, 'POST', '/v1/chat/completions', $1, $2)`,
		verdict, at); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
}

// TestIntegrationComplianceGated verifies the compliance endpoints are gated
// behind the enterprise `compliance` feature (402 in OSS) and that report
// generation requires the admin role (403 for viewers/operators).
func TestIntegrationComplianceGated(t *testing.T) {
	_, client, baseURL := setupIntegrationTest(t)

	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/admin/compliance/reports", map[string]any{"framework": "soc2"}},
		{"GET", "/api/admin/compliance/reports", nil},
		{"GET", "/api/admin/compliance/reports/1", nil},
		{"GET", "/api/admin/compliance/reports/1/export?format=csv", nil},
	} {
		resp := doJSON(t, client, baseURL, tc.method, tc.path, tc.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusPaymentRequired {
			t.Errorf("%s %s without license: status %d, want 402", tc.method, tc.path, resp.StatusCode)
		}
	}

	_, lclient, lbase := setupLicensedIntegrationTest(t)
	resp := doJSON(t, lclient, lbase, "POST", "/api/admin/admins", map[string]any{
		"username": "comp-viewer", "password": "viewerpass1", "role": "viewer",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create viewer: status %d", resp.StatusCode)
	}
	viewer := loginAs(t, lbase, "comp-viewer", "viewerpass1")
	resp = doJSON(t, viewer, lbase, "GET", "/api/admin/compliance/reports", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("viewer GET reports: status %d, want 200", resp.StatusCode)
	}
	resp = doJSON(t, viewer, lbase, "POST", "/api/admin/compliance/reports", map[string]any{"framework": "soc2"})
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("viewer POST report: status %d, want 403", resp.StatusCode)
	}
}

// createBlockPolicy creates a global guardrail policy with the given rules.
func createBlockPolicy(t *testing.T, client *http.Client, baseURL, name string, rules []map[string]any) {
	t.Helper()
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/guardrails/policies", map[string]any{
		"name": name, "scope_type": "global", "rules": rules,
	})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("create policy %s: status %d, body %s", name, resp.StatusCode, body)
	}
}

// TestIntegrationComplianceReportOWASP generates an OWASP LLM Top 10 report
// over a mixed evidence base and verifies the controls, the period scoping,
// the history endpoints, and both exports.
func TestIntegrationComplianceReportOWASP(t *testing.T) {
	mock := mockUpstream(t)
	_, client, baseURL := setupLicensedIntegrationTest(t)
	createGuardrailTestFixture(t, client, baseURL, mock.URL)

	// Enforcing rules: keyword block (LLM01/LLM07), pii mask (LLM02/LLM05).
	createBlockPolicy(t, client, baseURL, "enforce", []map[string]any{
		{"type": "keyword", "pattern": "forbidden-topic", "action": "block", "target": "request"},
		{"type": "pii", "kind": "email", "action": "mask", "target": "both"},
	})

	// Audit evidence: one blocked event inside the default period, one 40
	// days ago (only inside a wide explicit period).
	seedAuditEvent(t, "blocked", time.Now())
	seedAuditEvent(t, "blocked", time.Now().Add(-40*24*time.Hour))

	// Validation.
	for _, tc := range []struct {
		name string
		body map[string]any
	}{
		{"bad framework", map[string]any{"framework": "pci"}},
		{"bad from", map[string]any{"framework": "soc2", "period_from": "yesterday"}},
		{"bad to", map[string]any{"framework": "soc2", "period_to": "tomorrow"}},
		{"from after to", map[string]any{"framework": "soc2",
			"period_from": time.Now().UTC().Format(time.RFC3339),
			"period_to":   time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)}},
	} {
		resp := doJSON(t, client, baseURL, "POST", "/api/admin/compliance/reports", tc.body)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400 (body %s)", tc.name, resp.StatusCode, body)
		}
	}

	// Generate with a wide explicit period: both blocked events count.
	wideFrom := time.Now().Add(-60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/compliance/reports", map[string]any{
		"framework": "owasp_llm_top10", "period_from": wideFrom,
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("generate owasp report: status %d, body %s", resp.StatusCode, body)
	}
	var report complianceReport
	decodeRespJSON(t, resp, &report)
	if report.ID == 0 || report.Framework != "owasp_llm_top10" || report.FrameworkName == "" {
		t.Fatalf("report header: %+v", report)
	}
	if report.GeneratedBy != "testadmin" {
		t.Errorf("generated_by = %q, want testadmin", report.GeneratedBy)
	}
	if len(report.Controls) != 10 {
		t.Fatalf("controls = %d, want 10", len(report.Controls))
	}
	byID := map[string]complianceControl{}
	for _, c := range report.Controls {
		byID[c.ID] = c
	}
	if c := byID["LLM08"]; c.Status != "not_applicable" {
		t.Errorf("LLM08 status = %q, want not_applicable", c.Status)
	}
	if c := byID["LLM01"]; c.Status != "pass" || c.Evidence["matching_rules"] < 1 || c.Evidence["blocked_events"] != 2 {
		t.Errorf("LLM01 = %+v, want pass with matching rules and 2 blocked events", c)
	}
	if c := byID["LLM02"]; c.Status != "pass" {
		t.Errorf("LLM02 status = %q, want pass (pii mask rule)", c.Status)
	}
	if c := byID["LLM09"]; c.Status != "fail" {
		t.Errorf("LLM09 status = %q, want fail (no toxicity rule enforces)", c.Status)
	}
	if c := byID["LLM03"]; c.Status != "fail" {
		t.Errorf("LLM03 status = %q, want fail (upstream not risk-assessed)", c.Status)
	}
	// Summary consistency.
	if report.Summary.Total != 10 || report.Summary.Pass+report.Summary.Fail+report.Summary.NotApplicable != 10 {
		t.Errorf("summary = %+v", report.Summary)
	}
	if report.Summary.PassRatio <= 0 || report.Summary.PassRatio > 1 {
		t.Errorf("pass_ratio = %v", report.Summary.PassRatio)
	}

	// Default period (no period_from): only the recent blocked event counts.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/compliance/reports", map[string]any{
		"framework": "owasp_llm_top10",
	})
	var reportDefault complianceReport
	decodeRespJSON(t, resp, &reportDefault)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("generate default-period report: status %d", resp.StatusCode)
	}
	for _, c := range reportDefault.Controls {
		if c.ID == "LLM01" && c.Evidence["blocked_events"] != 1 {
			t.Errorf("default period LLM01 blocked_events = %d, want 1", c.Evidence["blocked_events"])
		}
	}

	// History: two reports, newest first, with count summaries.
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/compliance/reports", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list reports: status %d", resp.StatusCode)
	}
	var rows []struct {
		ID        int64             `json:"id"`
		Framework string            `json:"framework"`
		Summary   complianceSummary `json:"summary"`
	}
	decodeRespJSON(t, resp, &rows)
	if len(rows) != 2 || rows[0].ID != reportDefault.ID {
		t.Fatalf("list reports: %+v", rows)
	}
	if rows[0].Summary.Total != 10 {
		t.Errorf("list summary = %+v", rows[0].Summary)
	}

	// Detail: the full stored report.
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/compliance/reports/%d", report.ID), nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("get report: status %d", resp.StatusCode)
	}
	var detail complianceReport
	decodeRespJSON(t, resp, &detail)
	if len(detail.Controls) != 10 || detail.GeneratedBy != "testadmin" {
		t.Errorf("detail: %d controls, generated_by %q", len(detail.Controls), detail.GeneratedBy)
	}

	// CSV export.
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/compliance/reports/%d/export?format=csv", report.ID), nil)
	csvBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("csv export: status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Errorf("csv content-type = %q", ct)
	}
	if !strings.Contains(string(csvBody), "control_id") ||
		!strings.Contains(string(csvBody), "LLM01") ||
		!strings.Contains(string(csvBody), "blocked_events=2") {
		t.Errorf("csv body:\n%s", csvBody)
	}

	// HTML export.
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/compliance/reports/%d/export?format=html", report.ID), nil)
	htmlBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("html export: status %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Errorf("html content-type = %q", ct)
	}
	if !strings.Contains(string(htmlBody), "<table") || !strings.Contains(string(htmlBody), "LLM01") {
		t.Errorf("html body missing table/controls:\n%.200s", htmlBody)
	}

	// Export errors.
	resp = doJSON(t, client, baseURL, "GET", fmt.Sprintf("/api/admin/compliance/reports/%d/export?format=xml", report.ID), nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("export xml: status %d, want 400", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/compliance/reports/999999/export?format=csv", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("export unknown id: status %d, want 404", resp.StatusCode)
	}
	resp = doJSON(t, client, baseURL, "GET", "/api/admin/compliance/reports/999999", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("detail unknown id: status %d, want 404", resp.StatusCode)
	}
}

// TestIntegrationComplianceReportNISTandSOC2 generates the NIST AI RMF and
// SOC 2-style reports and checks the control mapping against the evidence.
func TestIntegrationComplianceReportNISTandSOC2(t *testing.T) {
	_, client, baseURL := setupLicensedIntegrationTest(t)

	// Inventory: an https upstream, a team, a key (no proxy traffic needed).
	upID := createUpstream(t, client, baseURL, "prod", "https://api.example.com")
	teamID, _ := createTeamAndKey(t, client, baseURL, "nist-team", upID)
	_ = teamID
	seedAuditEvent(t, "allowed", time.Now())

	// NIST AI RMF.
	resp := doJSON(t, client, baseURL, "POST", "/api/admin/compliance/reports", map[string]any{
		"framework": "nist_ai_rmf",
	})
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("generate nist report: status %d, body %s", resp.StatusCode, body)
	}
	var nist complianceReport
	decodeRespJSON(t, resp, &nist)
	if nist.FrameworkName == "" || len(nist.Controls) != 10 {
		t.Fatalf("nist report: %d controls", len(nist.Controls))
	}
	nistByID := map[string]complianceControl{}
	for _, c := range nist.Controls {
		nistByID[c.ID] = c
		if !strings.HasPrefix(c.ID, "GV-") && !strings.HasPrefix(c.ID, "MP-") &&
			!strings.HasPrefix(c.ID, "ME-") && !strings.HasPrefix(c.ID, "MG-") {
			t.Errorf("nist control id %q lacks a function prefix", c.ID)
		}
	}
	if c := nistByID["MP-1"]; c.Status != "pass" || c.Evidence["upstreams"] != 1 {
		t.Errorf("MP-1 = %+v, want pass with 1 upstream", c)
	}
	if c := nistByID["ME-1"]; c.Status != "pass" || c.Evidence["audit_events"] != 1 {
		t.Errorf("ME-1 = %+v, want pass with 1 audit event", c)
	}
	if c := nistByID["ME-3"]; c.Status != "fail" {
		t.Errorf("ME-3 status = %q, want fail (no red-team runs)", c.Status)
	}
	if c := nistByID["MG-1"]; c.Status != "fail" {
		t.Errorf("MG-1 status = %q, want fail (no alert channels)", c.Status)
	}
	if c := nistByID["GV-1"]; c.Status != "pass" || c.Evidence["policies_enabled"] < 1 {
		t.Errorf("GV-1 = %+v, want pass (the enabled default policy counts)", c)
	}

	// SOC 2-style.
	resp = doJSON(t, client, baseURL, "POST", "/api/admin/compliance/reports", map[string]any{
		"framework": "soc2",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("generate soc2 report: status %d", resp.StatusCode)
	}
	var soc2 complianceReport
	decodeRespJSON(t, resp, &soc2)
	if len(soc2.Controls) != 8 {
		t.Fatalf("soc2 report: %d controls, want 8", len(soc2.Controls))
	}
	soc2ByID := map[string]complianceControl{}
	for _, c := range soc2.Controls {
		soc2ByID[c.ID] = c
		if !strings.HasPrefix(c.ID, "CC") {
			t.Errorf("soc2 control id %q lacks a CC prefix", c.ID)
		}
	}
	if c := soc2ByID["CC6.1"]; c.Status != "pass" || c.Evidence["virtual_keys"] != 1 {
		t.Errorf("CC6.1 = %+v, want pass with 1 key", c)
	}
	if c := soc2ByID["CC6.7"]; c.Status != "pass" || c.Evidence["upstreams_tls"] != 1 {
		t.Errorf("CC6.7 = %+v, want pass (https upstream)", c)
	}
	if c := soc2ByID["CC7.1"]; c.Status != "pass" || c.Evidence["audit_events"] != 1 {
		t.Errorf("CC7.1 = %+v, want pass", c)
	}
	if c := soc2ByID["CC7.3"]; c.Status != "fail" {
		t.Errorf("CC7.3 status = %q, want fail (no red-team runs)", c.Status)
	}
}
