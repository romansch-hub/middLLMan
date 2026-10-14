package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/auth"
	"github.com/romansch-hub/middLLMan/internal/oidc"
)

// oidcSettings is the DB row for OIDC configuration.
type oidcSettings struct {
	TenantID     string
	ClientID     string
	ClientSecret string
	RedirectURL  string
}

// ssoStateCookie stores the OAuth state + code verifier between redirect and
// callback. It is short-lived and HttpOnly.
const ssoStateCookie = "mllm_sso_state"

// ssoState holds the state and PKCE code verifier for one login attempt.
type ssoState struct {
	State        string
	CodeVerifier string
}

// loadOIDCSettings reads the OIDC configuration from the database. Returns
// nil if not configured.
func (s *Server) loadOIDCSettings(ctx context.Context) *oidcSettings {
	var cfg oidcSettings
	err := s.pool.QueryRow(ctx,
		`SELECT tenant_id, client_id, client_secret, redirect_url FROM oidc_settings LIMIT 1`,
	).Scan(&cfg.TenantID, &cfg.ClientID, &cfg.ClientSecret, &cfg.RedirectURL)
	if err != nil {
		return nil
	}
	return &cfg
}

// oidcClient builds an OIDC client from the DB settings.
func (s *Server) oidcClient(cfg *oidcSettings) *oidc.Client {
	issuer := "https://login.microsoftonline.com/" + cfg.TenantID + "/v2.0"
	return oidc.NewClient(oidc.Config{
		Issuer:       issuer,
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  cfg.RedirectURL,
		Scopes:       []string{"openid", "profile", "email", "User.Read", "GroupMember.Read.All"},
	})
}

// ssoLogin initiates the OIDC authorization code flow. Gated behind the
// enterprise "sso" license feature.
func (s *Server) ssoLogin(w http.ResponseWriter, r *http.Request) {
	// Gate: enterprise SSO feature.
	st := s.loadLicenseStatus()
	if !st.HasFeature("sso") {
		writeJSON(w, http.StatusPaymentRequired, map[string]string{
			"error":   "SSO requires an enterprise license",
			"feature": "sso",
		})
		return
	}

	cfg := s.loadOIDCSettings(r.Context())
	if cfg == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SSO is not configured"})
		return
	}

	state, err := oidc.GenerateState()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	client := s.oidcClient(cfg)
	authURL, codeVerifier, err := client.AuthURL(r.Context(), state)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to build auth URL: " + err.Error()})
		return
	}

	// Store state + code verifier in a short-lived cookie.
	stateData := state + ":" + codeVerifier
	http.SetCookie(w, &http.Cookie{
		Name:     ssoStateCookie,
		Value:    base64.RawURLEncoding.EncodeToString([]byte(stateData)),
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.cfg.CookieSecure,
		MaxAge:   300, // 5 minutes
	})

	http.Redirect(w, r, authURL, http.StatusFound)
}

// ssoCallback handles the OIDC callback: validates the ID token, JIT-provisions
// the user, maps groups to teams, and creates a session.
func (s *Server) ssoCallback(w http.ResponseWriter, r *http.Request) {
	// Gate: enterprise SSO feature.
	st := s.loadLicenseStatus()
	if !st.HasFeature("sso") {
		writeJSON(w, http.StatusPaymentRequired, map[string]string{
			"error":   "SSO requires an enterprise license",
			"feature": "sso",
		})
		return
	}

	cfg := s.loadOIDCSettings(r.Context())
	if cfg == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SSO is not configured"})
		return
	}

	// Verify state.
	stateCookie, err := r.Cookie(ssoStateCookie)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing state cookie"})
		return
	}
	stateData, err := base64.RawURLEncoding.DecodeString(stateCookie.Value)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid state cookie"})
		return
	}
	parts := strings.SplitN(string(stateData), ":", 2)
	if len(parts) != 2 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid state cookie"})
		return
	}
	savedState, codeVerifier := parts[0], parts[1]

	// Clear the state cookie.
	http.SetCookie(w, &http.Cookie{
		Name: ssoStateCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: s.cfg.CookieSecure,
	})

	// Validate state parameter.
	if r.URL.Query().Get("state") != savedState {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "state mismatch"})
		return
	}

	// Check for error from the provider.
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		desc := r.URL.Query().Get("error_description")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "SSO error: " + errParam + " " + desc})
		return
	}

	code := r.URL.Query().Get("code")
	if code == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "missing authorization code"})
		return
	}

	// Exchange code for tokens.
	client := s.oidcClient(cfg)
	tokens, err := client.Exchange(r.Context(), code, codeVerifier)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "token exchange failed: " + err.Error()})
		return
	}

	// Validate ID token.
	claims, err := client.VerifyIDToken(r.Context(), tokens.IDToken)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "ID token validation failed: " + err.Error()})
		return
	}

	// JIT provision the user.
	userID, err := s.provisionSSOUser(r.Context(), claims)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to provision user"})
		return
	}

	// Create session.
	token, err := auth.CreateSession(r.Context(), s.pool, "user", userID, sessionTTL)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	setSessionCookie(w, token, s.cfg.CookieSecure, sessionTTL)

	// Redirect to /me.
	http.Redirect(w, r, "/me", http.StatusFound)
}

// provisionSSOUser creates or updates a user from SSO claims. Maps Entra
// groups to teams via team_group_mappings.
func (s *Server) provisionSSOUser(ctx context.Context, claims *oidc.Claims) (int64, error) {
	email := strings.ToLower(strings.TrimSpace(claims.Email))
	if email == "" {
		// Fall back to subject if email claim is missing.
		email = claims.Subject + "@sso.local"
	}

	// Resolve team from group mappings.
	var teamID *int64
	if len(claims.Groups) > 0 {
		// Find the first group that maps to a team.
		for _, groupID := range claims.Groups {
			var tid int64
			err := s.pool.QueryRow(ctx,
				`SELECT team_id FROM team_group_mappings WHERE group_id = $1 LIMIT 1`, groupID,
			).Scan(&tid)
			if err == nil {
				teamID = &tid
				break
			}
		}
	}

	// Upsert user: insert if new, update team if existing.
	var userID int64
	err := s.pool.QueryRow(ctx,
		`INSERT INTO users (email, password_hash, team_id)
		 VALUES ($1, '', $2)
		 ON CONFLICT (email) DO UPDATE SET team_id = EXCLUDED.team_id
		 RETURNING id`,
		email, teamID,
	).Scan(&userID)
	if err == pgx.ErrNoRows {
		// Shouldn't happen with RETURNING, but handle gracefully.
		err = s.pool.QueryRow(ctx, `SELECT id FROM users WHERE email = $1`, email).Scan(&userID)
	}
	return userID, err
}

var _ = time.Now
