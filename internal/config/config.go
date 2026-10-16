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
	// IntentAnomalyThreshold is the z-score at which a request's prompt
	// volume is flagged as a volume anomaly (MLLM_INTENT_ANOMALY_THRESHOLD,
	// default 3.0). Categorical signals (model drift, active-hours
	// deviation) always record.
	IntentAnomalyThreshold float64
	// IntentAnomalyAction is what the proxy does with a recorded anomaly:
	// "warn" (audit + response header), "block" (403), or "log" (anomaly
	// row only). MLLM_INTENT_ANOMALY_ACTION, default "warn".
	IntentAnomalyAction string
	// IntentMinSamples is the minimum baseline sample size before inline
	// scoring applies (MLLM_INTENT_MIN_SAMPLES, default 10).
	IntentMinSamples int
	// IntentExfiltrationSigma is the multiple of the baseline completion
	// stddev beyond which a response is flagged as an exfiltration
	// anomaly (MLLM_INTENT_EXFILTRATION_SIGMA, default 5.0).
	IntentExfiltrationSigma float64
}

// DefaultIntentAnomalyThreshold is the default volume z-score trigger.
const DefaultIntentAnomalyThreshold = 3.0

// DefaultIntentMinSamples is the default minimum baseline sample size
// before inline scoring applies.
const DefaultIntentMinSamples = 10

// DefaultIntentExfiltrationSigma is the default exfiltration sigma multiple.
const DefaultIntentExfiltrationSigma = 5.0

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
		IntentAnomalyThreshold: getEnvFloat64("MLLM_INTENT_ANOMALY_THRESHOLD",
			DefaultIntentAnomalyThreshold),
		IntentAnomalyAction: getEnv("MLLM_INTENT_ANOMALY_ACTION", "warn"),
		IntentMinSamples:    getEnvInt("MLLM_INTENT_MIN_SAMPLES", DefaultIntentMinSamples),
		IntentExfiltrationSigma: getEnvFloat64("MLLM_INTENT_EXFILTRATION_SIGMA",
			DefaultIntentExfiltrationSigma),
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

func getEnvInt(key string, fallback int) int {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fallback
	}
	return n
}

func getEnvFloat64(key string, fallback float64) float64 {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return fallback
	}
	return f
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
