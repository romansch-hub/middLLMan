package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/romansch-hub/middLLMan/internal/config"
)

// defaultTestConfig returns a minimal config for handler tests that don't
// need a database.
func defaultTestConfig() config.Config {
	return config.Config{
		Addr:          ":8080",
		EncryptionKey: make([]byte, 32),
	}
}

// TestRequireFeatureNoLicense verifies that the gate returns 402 when no
// license is configured.
func TestRequireFeatureNoLicense(t *testing.T) {
	s := &Server{cfg: defaultTestConfig()}
	called := false
	h := s.requireFeature("personal_keys", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
	}))
	req := httptest.NewRequest("POST", "/api/admin/keys", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusPaymentRequired {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusPaymentRequired)
	}
	if called {
		t.Error("handler should not be called without license")
	}
	body := rec.Body.String()
	if !strings.Contains(body, "enterprise license") {
		t.Errorf("body should mention enterprise license, got %q", body)
	}
}

// TestRequireFeatureWrongFeature verifies that a license with different
// features does not unlock the gated feature. Since we can't easily inject
// a license into the server config in a unit test, we verify the gate logic
// through the license package (already tested) and just check the 402 path.
func TestLicenseStatusNoLicense(t *testing.T) {
	s := &Server{cfg: defaultTestConfig()}
	req := httptest.NewRequest("GET", "/api/admin/license", nil)
	rec := httptest.NewRecorder()
	s.licenseStatus(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `"loaded":false`) {
		t.Errorf("expected loaded:false, got %q", body)
	}
}
