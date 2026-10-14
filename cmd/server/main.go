package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os/signal"
	"syscall"
	"time"

	"github.com/romansch-hub/middLLMan/internal/auth"
	"github.com/romansch-hub/middLLMan/internal/config"
	"github.com/romansch-hub/middLLMan/internal/db"
	"github.com/romansch-hub/middLLMan/internal/migrations"
	"github.com/romansch-hub/middLLMan/internal/server"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := db.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	defer pool.Close()

	if err := migrations.Run(ctx, pool); err != nil {
		log.Fatalf("migrations: %v", err)
	}

	if err := auth.BootstrapAdmin(ctx, pool, cfg.AdminUsername, cfg.AdminPassword); err != nil {
		log.Fatalf("bootstrap admin: %v", err)
	}

	// Log license status at startup.
	if st := server.LoadStatus(cfg.License, cfg.LicenseFile); st.Loaded {
		if st.Valid {
			log.Printf("license: %s edition, customer %q, expires %s (grace: %v)",
				st.Edition, st.Customer, st.ExpiresAt.Format("2006-01-02"), st.InGrace)
		} else {
			log.Printf("license: loaded but invalid/expired (customer %q)", st.Customer)
		}
	} else if st.Error != "" {
		log.Printf("license: %s", st.Error)
	} else {
		log.Printf("license: none (OSS mode)")
	}

	srv := &http.Server{Addr: cfg.Addr, Handler: server.New(pool, cfg)}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	log.Printf("middLLMan listening on %s", cfg.Addr)

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("shutdown: %v", err)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("serve: %v", err)
		}
	}
}
