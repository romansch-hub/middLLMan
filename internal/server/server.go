package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/license"
	"github.com/romansch-hub/middLLMan/internal/web"
)

// New builds the root HTTP handler.
func New(pool *pgxpool.Pool, cfg config.Config) http.Handler {
	return NewServer(pool, cfg)
}

// NewServer builds the Server (which implements http.Handler). Enterprise
// background workers are started separately via StartEnterpriseWorkers.
func NewServer(pool *pgxpool.Pool, cfg config.Config) *Server {
	s := &Server{pool: pool, cfg: cfg, qos: newQoSManager(pool), ratelimits: newRateLimiter(), models: newModelRegistry()}
	if s.cfg.GuardrailsMaxBodyBytes <= 0 {
		s.cfg.GuardrailsMaxBodyBytes = config.DefaultGuardrailsMaxBodyBytes
	}
	// Intent scoring defaults (v3 M6) for configs built directly in tests.
	if s.cfg.IntentAnomalyThreshold <= 0 {
		s.cfg.IntentAnomalyThreshold = config.DefaultIntentAnomalyThreshold
	}
	if s.cfg.IntentAnomalyAction == "" {
		s.cfg.IntentAnomalyAction = "warn"
	}
	if s.cfg.IntentMinSamples <= 0 {
		s.cfg.IntentMinSamples = config.DefaultIntentMinSamples
	}
	if s.cfg.IntentExfiltrationSigma <= 0 {
		s.cfg.IntentExfiltrationSigma = config.DefaultIntentExfiltrationSigma
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", health)
	mux.HandleFunc("POST /api/admin/login", s.adminLogin)
	mux.HandleFunc("POST /api/admin/logout", s.adminLogout)
	mux.Handle("GET /api/admin/me", s.requireAdmin(http.HandlerFunc(s.adminMe)))

	mux.Handle("GET /api/admin/upstreams", s.requireAdmin(http.HandlerFunc(s.listUpstreams)))
	mux.Handle("POST /api/admin/upstreams", s.requireAdmin(s.requireRole(roleAdmin, http.HandlerFunc(s.createUpstream))))
	mux.Handle("PATCH /api/admin/upstreams/{id}", s.requireAdmin(s.requireRole(roleAdmin, http.HandlerFunc(s.updateUpstream))))
	mux.Handle("DELETE /api/admin/upstreams/{id}", s.requireAdmin(s.requireRole(roleAdmin, http.HandlerFunc(s.deleteUpstream))))

	mux.Handle("GET /api/admin/teams", s.requireAdmin(http.HandlerFunc(s.listTeams)))
	mux.Handle("POST /api/admin/teams", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createTeam))))
	mux.Handle("PATCH /api/admin/teams/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.updateTeam))))
	mux.Handle("DELETE /api/admin/teams/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.deleteTeam))))

	mux.Handle("GET /api/admin/keys", s.requireAdmin(http.HandlerFunc(s.listKeys)))
	mux.Handle("POST /api/admin/keys", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createKey))))
	mux.Handle("PATCH /api/admin/keys/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.updateKey))))
	mux.Handle("POST /api/admin/keys/{id}/revoke", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.revokeKey))))

	mux.Handle("GET /api/admin/invitations", s.requireAdmin(http.HandlerFunc(s.listInvitations)))
	mux.Handle("POST /api/admin/invitations", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createInvitation))))
	mux.Handle("DELETE /api/admin/invitations/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.deleteInvitation))))

	mux.Handle("GET /api/admin/users", s.requireAdmin(http.HandlerFunc(s.listUsers)))

	mux.Handle("GET /api/admin/license", s.requireAdmin(http.HandlerFunc(s.licenseStatus)))

	// Budgets, usage, QoS (admin).
	mux.Handle("GET /api/admin/budgets", s.requireAdmin(http.HandlerFunc(s.listBudgets)))
	mux.Handle("POST /api/admin/budgets", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createBudget))))
	mux.Handle("DELETE /api/admin/budgets", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.deleteBudget))))
	mux.Handle("GET /api/admin/usage", s.requireAdmin(http.HandlerFunc(s.usageStats)))
	mux.Handle("GET /api/admin/qos", s.requireAdmin(http.HandlerFunc(s.qosDashboard)))

	// v2.5 E2: upstream-spend budgets — feature `upstream_budgets`.
	mux.Handle("GET /api/admin/upstream-budgets", s.requireAdmin(s.requireFeature("upstream_budgets", http.HandlerFunc(s.listUpstreamBudgets))))
	mux.Handle("POST /api/admin/upstream-budgets", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("upstream_budgets", http.HandlerFunc(s.createUpstreamBudget)))))
	mux.Handle("DELETE /api/admin/upstream-budgets/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("upstream_budgets", http.HandlerFunc(s.deleteUpstreamBudget)))))

	// v2.5 E3: priority-tier management + tier-change audit — feature
	// `tier_management`.
	mux.Handle("GET /api/admin/priority-tiers", s.requireAdmin(s.requireFeature("tier_management", http.HandlerFunc(s.listPriorityTiers))))
	mux.Handle("POST /api/admin/priority-tiers", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("tier_management", http.HandlerFunc(s.createPriorityTier)))))
	mux.Handle("PATCH /api/admin/priority-tiers/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("tier_management", http.HandlerFunc(s.updatePriorityTier)))))
	mux.Handle("DELETE /api/admin/priority-tiers/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("tier_management", http.HandlerFunc(s.deletePriorityTier)))))
	mux.Handle("GET /api/admin/priority-tiers/audit", s.requireAdmin(s.requireFeature("tier_management", http.HandlerFunc(s.listTierChangeAudit))))

	// Guardrails policies/rules + audit log (v2, docs/plan-v2-guardrails.md).
	mux.Handle("GET /api/admin/guardrails/policies", s.requireAdmin(http.HandlerFunc(s.listGuardrailPolicies)))
	mux.Handle("POST /api/admin/guardrails/policies", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createGuardrailPolicy))))
	mux.Handle("PATCH /api/admin/guardrails/policies/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.updateGuardrailPolicy))))
	mux.Handle("DELETE /api/admin/guardrails/policies/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.deleteGuardrailPolicy))))
	mux.Handle("GET /api/admin/guardrails/policies/{id}/rules", s.requireAdmin(http.HandlerFunc(s.listGuardrailRules)))
	mux.Handle("POST /api/admin/guardrails/policies/{id}/rules", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.createGuardrailRule))))
	mux.Handle("PATCH /api/admin/guardrails/rules/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.updateGuardrailRule))))
	mux.Handle("DELETE /api/admin/guardrails/rules/{id}", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.deleteGuardrailRule))))
	mux.Handle("GET /api/admin/guardrails/kinds", s.requireAdmin(http.HandlerFunc(s.guardrailKinds)))
	mux.Handle("POST /api/admin/guardrails/test", s.requireAdmin(s.requireRole(roleOperator, http.HandlerFunc(s.testGuardrails))))
	mux.Handle("GET /api/admin/audit", s.requireAdmin(http.HandlerFunc(s.listAudit)))
	mux.Handle("GET /api/admin/audit/export", s.requireAdmin(http.HandlerFunc(s.exportAudit)))
	mux.Handle("GET /api/admin/audit/summary", s.requireAdmin(http.HandlerFunc(s.auditSummary)))
	mux.Handle("GET /api/admin/catalog/models", s.requireAdmin(http.HandlerFunc(s.modelCatalog)))

	// Enterprise SSO admin endpoints (gated by license).
	mux.Handle("GET /api/admin/sso", s.requireAdmin(http.HandlerFunc(s.getSSOSettings)))
	mux.Handle("PUT /api/admin/sso", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("sso", http.HandlerFunc(s.putSSOSettings)))))
	mux.Handle("GET /api/admin/sso/group-mappings", s.requireAdmin(http.HandlerFunc(s.listGroupMappings)))
	mux.Handle("POST /api/admin/sso/group-mappings", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("sso", http.HandlerFunc(s.createGroupMapping)))))
	mux.Handle("DELETE /api/admin/sso/group-mappings/{id}", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("sso", http.HandlerFunc(s.deleteGroupMapping)))))

	// v3 M1: admin management (RBAC) — feature `admin_roles`, admin role only.
	mux.Handle("GET /api/admin/admins", s.requireAdmin(s.requireAdminRole(http.HandlerFunc(s.listAdmins))))
	mux.Handle("POST /api/admin/admins", s.requireAdmin(s.requireAdminRole(http.HandlerFunc(s.createAdmin))))
	mux.Handle("PATCH /api/admin/admins/{id}", s.requireAdmin(s.requireAdminRole(http.HandlerFunc(s.updateAdmin))))
	mux.Handle("POST /api/admin/admins/{id}/password", s.requireAdmin(s.requireAdminRole(http.HandlerFunc(s.setAdminPassword))))
	mux.Handle("DELETE /api/admin/admins/{id}", s.requireAdmin(s.requireAdminRole(http.HandlerFunc(s.deleteAdmin))))

	// v3 M2: AI inventory & shadow usage — feature `inventory`, read-only.
	mux.Handle("GET /api/admin/inventory", s.requireAdmin(s.requireFeature("inventory", http.HandlerFunc(s.inventoryOverview))))
	mux.Handle("GET /api/admin/inventory/shadow", s.requireAdmin(s.requireFeature("inventory", http.HandlerFunc(s.inventoryShadow))))

	// v3 M3: posture assessment — feature `posture`, read-only.
	mux.Handle("GET /api/admin/posture", s.requireAdmin(s.requireFeature("posture", http.HandlerFunc(s.postureOverview))))
	mux.Handle("GET /api/admin/posture/coverage", s.requireAdmin(s.requireFeature("posture", http.HandlerFunc(s.postureCoverage))))
	mux.Handle("GET /api/admin/posture/gaps", s.requireAdmin(s.requireFeature("posture", http.HandlerFunc(s.postureGaps))))

	// v3 M4: red teaming — feature `redteam`, admin role only.
	mux.Handle("GET /api/admin/redteam/corpus", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.redteamCorpus)))))
	mux.Handle("POST /api/admin/redteam/runs", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.createRedteamRun)))))
	mux.Handle("GET /api/admin/redteam/runs", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.listRedteamRuns)))))
	mux.Handle("GET /api/admin/redteam/runs/{id}", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.getRedteamRun)))))
	mux.Handle("GET /api/admin/redteam/runs/{id}/findings", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.listRedteamFindings)))))
	mux.Handle("POST /api/admin/redteam/runs/{id}/cancel", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.cancelRedteamRun)))))
	mux.Handle("POST /api/admin/redteam/findings/{id}/policy", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("redteam", http.HandlerFunc(s.redteamFindingPolicy)))))

	// v3 M5: NL policy compilation + behavioral specs — feature `nl_policies`.
	mux.Handle("POST /api/admin/policies/compile", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("nl_policies", http.HandlerFunc(s.compileNLPolicy)))))
	mux.Handle("GET /api/admin/behavioral-specs", s.requireAdmin(s.requireFeature("nl_policies", http.HandlerFunc(s.listBehavioralSpecs))))
	mux.Handle("POST /api/admin/behavioral-specs", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("nl_policies", http.HandlerFunc(s.upsertBehavioralSpec)))))
	mux.Handle("PATCH /api/admin/behavioral-specs/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("nl_policies", http.HandlerFunc(s.updateBehavioralSpec)))))

	// v3 M6: intent & anomaly detection — feature `intent`.
	mux.Handle("GET /api/admin/intent/baselines", s.requireAdmin(s.requireFeature("intent", http.HandlerFunc(s.listIntentBaselines))))
	mux.Handle("POST /api/admin/intent/baselines/recompute", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("intent", http.HandlerFunc(s.recomputeIntentBaselines)))))
	mux.Handle("GET /api/admin/intent/anomalies", s.requireAdmin(s.requireFeature("intent", http.HandlerFunc(s.listIntentAnomalies))))

	// v3 M7: alerting + SIEM streaming — feature `alerts`.
	mux.Handle("GET /api/admin/alert-channels", s.requireAdmin(s.requireFeature("alerts", http.HandlerFunc(s.listAlertChannels))))
	mux.Handle("POST /api/admin/alert-channels", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("alerts", http.HandlerFunc(s.createAlertChannel)))))
	mux.Handle("PATCH /api/admin/alert-channels/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("alerts", http.HandlerFunc(s.updateAlertChannel)))))
	mux.Handle("DELETE /api/admin/alert-channels/{id}", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("alerts", http.HandlerFunc(s.deleteAlertChannel)))))
	mux.Handle("POST /api/admin/alert-channels/{id}/test", s.requireAdmin(s.requireRole(roleOperator, s.requireFeature("alerts", http.HandlerFunc(s.testAlertChannel)))))

	// v3 M8: compliance reporting — feature `compliance`; generation is an
	// admin-role action, reads are any admin role.
	mux.Handle("POST /api/admin/compliance/reports", s.requireAdmin(s.requireRole(roleAdmin, s.requireFeature("compliance", http.HandlerFunc(s.createComplianceReport)))))
	mux.Handle("GET /api/admin/compliance/reports", s.requireAdmin(s.requireFeature("compliance", http.HandlerFunc(s.listComplianceReports))))
	mux.Handle("GET /api/admin/compliance/reports/{id}", s.requireAdmin(s.requireFeature("compliance", http.HandlerFunc(s.getComplianceReport))))
	mux.Handle("GET /api/admin/compliance/reports/{id}/export", s.requireAdmin(s.requireFeature("compliance", http.HandlerFunc(s.exportComplianceReport))))

	// Public / end-user endpoints.
	mux.HandleFunc("GET /api/invitations/{token}", s.getInvitationInfo)
	mux.HandleFunc("POST /api/invitations/{token}/redeem", s.redeemInvitation)
	mux.HandleFunc("POST /api/users/login", s.userLogin)
	mux.HandleFunc("POST /api/users/logout", s.userLogout)
	mux.Handle("GET /api/users/me", s.requireUser(http.HandlerFunc(s.userMe)))
	mux.Handle("GET /api/me/keys", s.requireUser(http.HandlerFunc(s.myKeys)))

	// SSO endpoints.
	mux.HandleFunc("GET /login/sso", s.ssoLogin)
	mux.HandleFunc("GET /api/auth/sso/callback", s.ssoCallback)

	// Proxy: any /v1/* request is forwarded to the key's upstream server.
	mux.HandleFunc("/v1/", s.proxy)

	mux.Handle("/", web.Handler())
	s.handler = logging(mux)
	return s
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.handler.ServeHTTP(w, r)
}

// Server carries shared dependencies for HTTP handlers.
type Server struct {
	pool       *pgxpool.Pool
	cfg        config.Config
	qos        *qosManager
	ratelimits *rateLimiter
	// models is the v2 observed-model registry feeding the model catalog.
	models  *modelRegistry
	handler http.Handler

	// License status cache (v3, docs/plan-v3-enterprise.md Decisions): the
	// hot path reads a 60s-TTL cached status; admin APIs re-verify per call
	// via loadLicenseStatus.
	licMu       sync.RWMutex
	licCached   license.Status
	licCachedAt time.Time
}

// cachedLicenseStatus returns the license status, cached for 60 seconds.
// Used by the proxy hot path and background workers (cheap); admin APIs use
// loadLicenseStatus for a fresh verification.
func (s *Server) cachedLicenseStatus() license.Status {
	s.licMu.RLock()
	if time.Since(s.licCachedAt) < 60*time.Second {
		st := s.licCached
		s.licMu.RUnlock()
		return st
	}
	s.licMu.RUnlock()
	st := s.loadLicenseStatus()
	s.licMu.Lock()
	s.licCached = st
	s.licCachedAt = time.Now()
	s.licMu.Unlock()
	return st
}

// StartEnterpriseWorkers launches the license-gated background workers (v3):
// the behavioral-baseline recomputer and the alert/SIEM forwarder. Workers
// no-op while the matching feature flag is not licensed. Wired up in
// cmd/server/main.go (defined in workers.go).
func (s *Server) StartEnterpriseWorkers(ctx context.Context) {
	s.startEnterpriseWorkers(ctx)
}

func health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

// decodeJSON decodes the request body into v, writing a 400 response and
// returning false on failure.
func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid request body"})
		return false
	}
	return true
}

// pathID parses the {id} path parameter, writing a 400 response and returning
// false on failure.
func pathID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid id"})
		return 0, false
	}
	return id, true
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}
