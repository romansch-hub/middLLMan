package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Session is an authenticated admin or user session.
type Session struct {
	ID        int64
	Subject   string // "admin" or "user"
	SubjectID int64
	ExpiresAt time.Time
}

// CreateSession creates a session for the given subject and returns the
// bearer token. Only the SHA-256 hash of the token is stored.
func CreateSession(ctx context.Context, pool *pgxpool.Pool, subject string, subjectID int64, ttl time.Duration) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	sum := sha256.Sum256(raw)
	_, err := pool.Exec(ctx,
		`INSERT INTO sessions (token_hash, subject, subject_id, expires_at) VALUES ($1, $2, $3, $4)`,
		hex.EncodeToString(sum[:]), subject, subjectID, time.Now().Add(ttl),
	)
	if err != nil {
		return "", err
	}
	return token, nil
}

// GetSession resolves a bearer token to its session. Expired sessions are
// deleted and reported as errors.
func GetSession(ctx context.Context, pool *pgxpool.Pool, token string) (*Session, error) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, errors.New("invalid session token")
	}
	sum := sha256.Sum256(raw)
	var s Session
	err = pool.QueryRow(ctx,
		`SELECT id, subject, subject_id, expires_at FROM sessions WHERE token_hash = $1`,
		hex.EncodeToString(sum[:]),
	).Scan(&s.ID, &s.Subject, &s.SubjectID, &s.ExpiresAt)
	if err != nil {
		return nil, err
	}
	if time.Now().After(s.ExpiresAt) {
		_, _ = pool.Exec(ctx, `DELETE FROM sessions WHERE id = $1`, s.ID)
		return nil, errors.New("session expired")
	}
	return &s, nil
}

// DeleteSession removes the session for a bearer token, if it exists.
func DeleteSession(ctx context.Context, pool *pgxpool.Pool, token string) error {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil
	}
	sum := sha256.Sum256(raw)
	_, err = pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, hex.EncodeToString(sum[:]))
	return err
}
