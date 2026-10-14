package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
)

// keyLen is the AES-256 key size in bytes.
const keyLen = 32

// DefaultKeyFile is used when MLLM_ENCRYPTION_KEY is not set. The file holds
// the base64-encoded key and is created with owner-only permissions on first
// run; keep it out of version control and back it up — losing it loses every
// encrypted secret.
const DefaultKeyFile = ".mllm-encryption-key"

// LoadKey resolves the encryption key: MLLM_ENCRYPTION_KEY (base64-encoded
// 32-byte key) wins; otherwise the key file (MLLM_ENCRYPTION_KEY_FILE, default
// DefaultKeyFile) is read, or generated on first run.
func LoadKey() ([]byte, error) {
	if v := os.Getenv("MLLM_ENCRYPTION_KEY"); v != "" {
		key, err := base64.StdEncoding.DecodeString(v)
		if err != nil || len(key) != keyLen {
			return nil, errors.New("MLLM_ENCRYPTION_KEY must be a base64-encoded 32-byte key")
		}
		return key, nil
	}

	path := os.Getenv("MLLM_ENCRYPTION_KEY_FILE")
	if path == "" {
		path = DefaultKeyFile
	}
	if raw, err := os.ReadFile(path); err == nil {
		key, err := base64.StdEncoding.DecodeString(string(raw))
		if err != nil || len(key) != keyLen {
			return nil, fmt.Errorf("encryption key file %s: must contain a base64-encoded 32-byte key", path)
		}
		return key, nil
	}

	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("generate encryption key file %s: %w", path, err)
	}
	fmt.Printf("generated encryption key file %s\n", path)
	return key, nil
}
