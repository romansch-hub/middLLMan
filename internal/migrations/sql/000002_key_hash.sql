-- 000002_key_hash.sql — add key_hash to virtual_keys for proxy lookup.
-- Virtual keys are stored encrypted (AES-GCM with random nonce), so the
-- proxy cannot look up a key by ciphertext. We store a SHA-256 hash of the
-- plaintext key, same pattern as session token_hash.

ALTER TABLE virtual_keys ADD COLUMN IF NOT EXISTS key_hash TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS virtual_keys_key_hash_idx ON virtual_keys (key_hash) WHERE key_hash IS NOT NULL;
