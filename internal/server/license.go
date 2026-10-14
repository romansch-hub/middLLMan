package server

import (
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/romansch-hub/middLLMan/internal/license"
)

// LoadStatus resolves the license from config (MLLM_LICENSE or
// MLLM_LICENSE_FILE) and evaluates it against the vendor public key.
func LoadStatus(licStr, licFile string) license.Status {
	pub, err := license.VendorPublicKey()
	if err != nil {
		return license.Status{Loaded: false, Error: err.Error()}
	}

	if licStr == "" && licFile != "" {
		raw, err := os.ReadFile(licFile)
		if err != nil {
			return license.Status{Loaded: false, Error: "failed to read license file: " + err.Error()}
		}
		licStr = strings.TrimSpace(string(raw))
	}
	if licStr == "" {
		return license.Status{Loaded: false}
	}

	p, err := license.Parse(licStr, pub)
	if err != nil {
		return license.Status{Loaded: true, Error: err.Error()}
	}
	return license.Evaluate(p, time.Now())
}

// loadLicenseStatus is a convenience wrapper using the server config.
func (s *Server) loadLicenseStatus() license.Status {
	return LoadStatus(s.cfg.License, s.cfg.LicenseFile)
}

// licenseStatus returns the current license status for the admin UI.
func (s *Server) licenseStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.loadLicenseStatus())
}

// requireFeature returns middleware that gates an endpoint behind an
// enterprise license feature. Without a valid feature, it returns 402.
func (s *Server) requireFeature(feature string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := s.loadLicenseStatus()
		if !st.HasFeature(feature) {
			writeJSON(w, http.StatusPaymentRequired, map[string]string{
				"error":  "this feature requires an enterprise license",
				"feature": feature,
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}
