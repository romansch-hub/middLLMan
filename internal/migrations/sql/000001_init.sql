-- 000001_init.sql — initial schema for middLLMan v1

CREATE TABLE IF NOT EXISTS admins (
    id            BIGSERIAL PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS upstream_servers (
    id                BIGSERIAL PRIMARY KEY,
    name              TEXT NOT NULL,
    base_url          TEXT NOT NULL,
    api_key_encrypted TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS teams (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    team_id       BIGINT REFERENCES teams (id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS virtual_keys (
    id                 BIGSERIAL PRIMARY KEY,
    key_encrypted      TEXT NOT NULL,
    label              TEXT NOT NULL,
    upstream_server_id BIGINT NOT NULL REFERENCES upstream_servers (id) ON DELETE CASCADE,
    team_id            BIGINT REFERENCES teams (id) ON DELETE CASCADE,
    user_id            BIGINT REFERENCES users (id) ON DELETE CASCADE,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at         TIMESTAMPTZ,
    CONSTRAINT virtual_keys_single_owner CHECK (
        (team_id IS NOT NULL AND user_id IS NULL)
        OR (team_id IS NULL AND user_id IS NOT NULL)
    )
);

CREATE TABLE IF NOT EXISTS invitations (
    id         BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    email      TEXT,
    team_id    BIGINT REFERENCES teams (id) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS sessions (
    id         BIGSERIAL PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    subject    TEXT NOT NULL CHECK (subject IN ('admin', 'user')),
    subject_id BIGINT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
