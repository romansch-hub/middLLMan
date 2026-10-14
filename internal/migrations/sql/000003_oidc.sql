-- 000003_oidc.sql — Entra ID SSO settings and group-to-team mappings (enterprise).

CREATE TABLE IF NOT EXISTS oidc_settings (
    id              BIGSERIAL PRIMARY KEY,
    -- Entra ID tenant ID (GUID). Issuer is https://login.microsoftonline.com/{tenant}/v2.0
    tenant_id       TEXT NOT NULL,
    client_id       TEXT NOT NULL,
    client_secret   TEXT NOT NULL,
    -- Redirect URI registered in Entra ID app registration.
    redirect_url    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Singleton: only one row expected.
CREATE UNIQUE INDEX IF NOT EXISTS oidc_settings_singleton ON oidc_settings ((true));

CREATE TABLE IF NOT EXISTS team_group_mappings (
    id              BIGSERIAL PRIMARY KEY,
    -- Entra ID group object ID (GUID) from the groups claim.
    group_id        TEXT NOT NULL,
    team_id         BIGINT NOT NULL REFERENCES teams (id) ON DELETE CASCADE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (group_id, team_id)
);

CREATE INDEX IF NOT EXISTS team_group_mappings_team_idx ON team_group_mappings (team_id);
