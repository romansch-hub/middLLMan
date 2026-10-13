package server

import (
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/web"
)

// New builds the root HTTP handler.
func New(pool *pgxpool.Pool, cfg config.Config) http.Handler {
	s := &Server{pool: pool, cfg: cfg}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", health)
	mux.HandleFunc("POST /api/admin/login", s.adminLogin)
	mux.HandleFunc("POST /api/admin/logout", s.adminLogout)
	mux.Handle("GET /api/admin/me", s.requireAdmin(http.HandlerFunc(s.adminMe)))
	mux.Handle("/", web.Handler())
	return logging(mux)
}

// Server carries shared dependencies for HTTP handlers.
type Server struct {
	pool *pgxpool.Pool
	cfg  config.Config
}

func health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
	})
}
