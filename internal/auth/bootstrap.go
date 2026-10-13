package auth

import (
	"context"
	"log"

	"github.com/jackc/pgx/v5/pgxpool"
)

// BootstrapAdmin creates the initial admin account on first run when
// MLLM_ADMIN_USERNAME and MLLM_ADMIN_PASSWORD are set. If an admin already
// exists, or no credentials are configured, it does nothing.
func BootstrapAdmin(ctx context.Context, pool *pgxpool.Pool, username, password string) error {
	var count int
	if err := pool.QueryRow(ctx, `SELECT COUNT(*) FROM admins`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	if username == "" || password == "" {
		log.Printf("warning: no admin account exists; set MLLM_ADMIN_USERNAME and MLLM_ADMIN_PASSWORD to create one")
		return nil
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO admins (username, password_hash) VALUES ($1, $2)`, username, hash,
	); err != nil {
		return err
	}
	log.Printf("created initial admin account %q", username)
	return nil
}
