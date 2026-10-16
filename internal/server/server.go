package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/web"
)

// New builds the root HTTP handler.
func New(pool *pgxpool.Pool, cfg config.Config) http.Handler {
	s := &Server{pool: pool, cfg: cfg, qos: newQoSManager(pool), ratelimits: newRateLimiter(), models: newModelRegistry()}
	if s.cfg.GuardrailsMaxBodyBytes <= 0 {
		s.cfg.GuardrailsMaxBodyBytes = config.DefaultGuardrailsMaxBodyBytes
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", health)
	mux.HandleFunc("POST /api/admin/login", s.adminLogin)
	mux.HandleFunc("POST /api/admin/logout", s.adminLogout)
	mux.Handle("GET /api/admin/me", s.requireAdmin(http.HandlerFunc(s.adminMe)))

	mux.Handle("GET /api/admin/upstreams", s.requireAdmin(http.HandlerFunc(s.listUpstreams)))
	mux.Handle("POST /api/admin/upstreams", s.requireAdmin(http.HandlerFunc(s.createUpstream)))
	mux.Handle("PATCH /api/admin/upstreams/{id}", s.requireAdmin(http.HandlerFunc(s.updateUpstream)))
	mux.Handle("DELETE /api/admin/upstreams/{id}", s.requireAdmin(http.HandlerFunc(s.deleteUpstream)))

	mux.Handle("GET /api/admin/teams", s.requireAdmin(http.HandlerFunc(s.listTeams)))
	mux.Handle("POST /api/admin/teams", s.requireAdmin(http.HandlerFunc(s.createTeam)))
	mux.Handle("PATCH /api/admin/teams/{id}", s.requireAdmin(http.HandlerFunc(s.updateTeam)))
	mux.Handle("DELETE /api/admin/teams/{id}", s.requireAdmin(http.HandlerFunc(s.deleteTeam)))

	mux.Handle("GET /api/admin/keys", s.requireAdmin(http.HandlerFunc(s.listKeys)))
	mux.Handle("POST /api/admin/keys", s.requireAdmin(http.HandlerFunc(s.createKey)))
	mux.Handle("PATCH /api/admin/keys/{id}", s.requireAdmin(http.HandlerFunc(s.updateKey)))
	mux.Handle("POST /api/admin/keys/{id}/revoke", s.requireAdmin(http.HandlerFunc(s.revokeKey)))

	mux.Handle("GET /api/admin/invitations", s.requireAdmin(http.HandlerFunc(s.listInvitations)))
	mux.Handle("POST /api/admin/invitations", s.requireAdmin(http.HandlerFunc(s.createInvitation)))
	mux.Handle("DELETE /api/admin/invitations/{id}", s.requireAdmin(http.HandlerFunc(s.deleteInvitation)))

	mux.Handle("GET /api/admin/users", s.requireAdmin(http.HandlerFunc(s.listUsers)))

	mux.Handle("GET /api/admin/license", s.requireAdmin(http.HandlerFunc(s.licenseStatus)))

	// Budgets, usage, QoS (admin).
	mux.Handle("GET /api/admin/budgets", s.requireAdmin(http.HandlerFunc(s.listBudgets)))
	mux.Handle("POST /api/admin/budgets", s.requireAdmin(http.HandlerFunc(s.createBudget)))
	mux.Handle("DELETE /api/admin/budgets", s.requireAdmin(http.HandlerFunc(s.deleteBudget)))
	mux.Handle("GET /api/admin/usage", s.requireAdmin(http.HandlerFunc(s.usageStats)))
	mux.Handle("GET /api/admin/qos", s.requireAdmin(http.HandlerFunc(s.qosDashboard)))

	// Guardrails policies/rules + audit log (v2, docs/plan-v2-guardrails.md).
	mux.Handle("GET /api/admin/guardrails/policies", s.requireAdmin(http.HandlerFunc(s.listGuardrailPolicies)))
	mux.Handle("POST /api/admin/guardrails/policies", s.requireAdmin(http.HandlerFunc(s.createGuardrailPolicy)))
	mux.Handle("PATCH /api/admin/guardrails/policies/{id}", s.requireAdmin(http.HandlerFunc(s.updateGuardrailPolicy)))
	mux.Handle("DELETE /api/admin/guardrails/policies/{id}", s.requireAdmin(http.HandlerFunc(s.deleteGuardrailPolicy)))
	mux.Handle("GET /api/admin/guardrails/policies/{id}/rules", s.requireAdmin(http.HandlerFunc(s.listGuardrailRules)))
	mux.Handle("POST /api/admin/guardrails/policies/{id}/rules", s.requireAdmin(http.HandlerFunc(s.createGuardrailRule)))
	mux.Handle("PATCH /api/admin/guardrails/rules/{id}", s.requireAdmin(http.HandlerFunc(s.updateGuardrailRule)))
	mux.Handle("DELETE /api/admin/guardrails/rules/{id}", s.requireAdmin(http.HandlerFunc(s.deleteGuardrailRule)))
	mux.Handle("GET /api/admin/guardrails/kinds", s.requireAdmin(http.HandlerFunc(s.guardrailKinds)))
	mux.Handle("POST /api/admin/guardrails/test", s.requireAdmin(http.HandlerFunc(s.testGuardrails)))
	mux.Handle("GET /api/admin/audit", s.requireAdmin(http.HandlerFunc(s.listAudit)))
	mux.Handle("GET /api/admin/audit/export", s.requireAdmin(http.HandlerFunc(s.exportAudit)))
	mux.Handle("GET /api/admin/audit/summary", s.requireAdmin(http.HandlerFunc(s.auditSummary)))
	mux.Handle("GET /api/admin/catalog/models", s.requireAdmin(http.HandlerFunc(s.modelCatalog)))

	// Enterprise SSO admin endpoints (gated by license).
	mux.Handle("GET /api/admin/sso", s.requireAdmin(http.HandlerFunc(s.getSSOSettings)))
	mux.Handle("PUT /api/admin/sso", s.requireAdmin(s.requireFeature("sso", http.HandlerFunc(s.putSSOSettings))))
	mux.Handle("GET /api/admin/sso/group-mappings", s.requireAdmin(http.HandlerFunc(s.listGroupMappings)))
	mux.Handle("POST /api/admin/sso/group-mappings", s.requireAdmin(s.requireFeature("sso", http.HandlerFunc(s.createGroupMapping))))
	mux.Handle("DELETE /api/admin/sso/group-mappings/{id}", s.requireAdmin(s.requireFeature("sso", http.HandlerFunc(s.deleteGroupMapping))))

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
	return logging(mux)
}

// Server carries shared dependencies for HTTP handlers.
type Server struct {
	pool       *pgxpool.Pool
	cfg        config.Config
	qos        *qosManager
	ratelimits *rateLimiter
	// models is the v2 observed-model registry feeding the model catalog.
	models *modelRegistry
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
