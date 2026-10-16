package config

import (
	"bufio"
	"os"
	"strconv"
	"strings"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// Config holds runtime configuration loaded from the environment.
type Config struct {
	Addr          string
	DatabaseURL   string
	AdminUsername string
	AdminPassword string
	CookieSecure  bool
	// EncryptionKey encrypts secrets at rest (upstream API keys, virtual
	// keys). Resolved from MLLM_ENCRYPTION_KEY or a generated key file.
	EncryptionKey []byte
	// License is the enterprise license string (MLLM_LICENSE), if any.
	License string
	// LicenseFile is a path to a file containing the license string
	// (MLLM_LICENSE_FILE), if any.
	LicenseFile string
	// GuardrailsFailClosed makes guardrail engine errors reject the request
	// (fail-closed) instead of allowing it (fail-open, the default).
	// MLLM_GUARDRAILS_FAIL_MODE=closed.
	GuardrailsFailClosed bool
	// GuardrailsMaxBodyBytes caps request/response body inspection
	// (MLLM_GUARDRAILS_MAX_BODY_BYTES, default 10 MiB). Bodies over the cap
	// are proxied and metered but not inspected.
	GuardrailsMaxBodyBytes int64
}

// DefaultGuardrailsMaxBodyBytes is the default body inspection cap (10 MiB).
const DefaultGuardrailsMaxBodyBytes int64 = 10 << 20

// Load reads configuration from environment variables, falling back to
// defaults. A .env file in the working directory is read first, best effort;
// real environment variables always win.
func Load() (Config, error) {
	loadDotEnv(".env")
	encryptionKey, err := crypto.LoadKey()
	if err != nil {
		return Config{}, err
	}
	return Config{
		Addr:                 getEnv("MLLM_ADDR", ":8080"),
		DatabaseURL:          getEnv("MLLM_DATABASE_URL", "postgres://middllman:middllman@localhost:5432/middllman?sslmode=disable"),
		AdminUsername:        getEnv("MLLM_ADMIN_USERNAME", ""),
		AdminPassword:        getEnv("MLLM_ADMIN_PASSWORD", ""),
		CookieSecure:         getEnvBool("MLLM_COOKIE_SECURE", false),
		EncryptionKey:        encryptionKey,
		License:              getEnv("MLLM_LICENSE", ""),
		LicenseFile:          getEnv("MLLM_LICENSE_FILE", ""),
		GuardrailsFailClosed: getEnv("MLLM_GUARDRAILS_FAIL_MODE", "") == "closed",
		GuardrailsMaxBodyBytes: getEnvInt64("MLLM_GUARDRAILS_MAX_BODY_BYTES",
			DefaultGuardrailsMaxBodyBytes),
	}, nil
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return fallback
}

func getEnvBool(key string, fallback bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}

func getEnvInt64(key string, fallback int64) int64 {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return fallback
	}
	return n
}

// loadDotEnv loads KEY=VALUE pairs from path. A missing file is not an error.
func loadDotEnv(path string) {
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if _, exists := os.LookupEnv(key); !exists {
			os.Setenv(key, value)
		}
	}
}
