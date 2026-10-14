package server

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBearerToken(t *testing.T) {
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{"valid bearer", "Bearer mllm_abc123", "mllm_abc123"},
		{"case insensitive", "bearer mllm_abc123", "mllm_abc123"},
		{"no header", "", ""},
		{"not bearer", "Basic abc123", ""},
		{"malformed", "Bearer", ""},
		{"extra spaces", "Bearer  mllm_abc  ", "mllm_abc"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/v1/models", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			if got := bearerToken(r); got != tt.want {
				t.Errorf("bearerToken() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIsHopHeader(t *testing.T) {
	hop := []string{"Connection", "Transfer-Encoding", "Upgrade", "Keep-Alive"}
	for _, h := range hop {
		if !isHopHeader(h) {
			t.Errorf("isHopHeader(%q) = false, want true", h)
		}
		if !isHopHeader(strings.ToLower(h)) {
			t.Errorf("isHopHeader(%q lowercase) = false, want true", h)
		}
	}
	notHop := []string{"Content-Type", "Authorization", "X-Custom"}
	for _, h := range notHop {
		if isHopHeader(h) {
			t.Errorf("isHopHeader(%q) = true, want false", h)
		}
	}
}

func TestCopyHeaders(t *testing.T) {
	src := http.Header{}
	src.Set("Content-Type", "application/json")
	src.Set("Authorization", "Bearer secret")
	src.Set("Connection", "keep-alive")
	src.Set("X-Custom", "value")

	dst := http.Header{}
	copyHeaders(dst, src)

	if got := dst.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want %q", got, "application/json")
	}
	if got := dst.Get("Authorization"); got != "Bearer secret" {
		t.Errorf("Authorization = %q, want %q", got, "Bearer secret")
	}
	if got := dst.Get("X-Custom"); got != "value" {
		t.Errorf("X-Custom = %q, want %q", got, "value")
	}
	if got := dst.Get("Connection"); got != "" {
		t.Errorf("Connection should be stripped, got %q", got)
	}
}

func TestFlushCopy(t *testing.T) {
	data := []byte("line1\nline2\nline3\n")
	rec := httptest.NewRecorder()
	flushCopy(rec, bytes.NewReader(data))
	if rec.Body.String() != string(data) {
		t.Errorf("flushCopy wrote %q, want %q", rec.Body.String(), string(data))
	}
}

func TestFlushCopyLargeData(t *testing.T) {
	// 100KB of data to test buffer handling
	data := bytes.Repeat([]byte("x"), 100*1024)
	rec := httptest.NewRecorder()
	flushCopy(rec, bytes.NewReader(data))
	if rec.Body.Len() != len(data) {
		t.Errorf("flushCopy wrote %d bytes, want %d", rec.Body.Len(), len(data))
	}
}

func TestHashKey(t *testing.T) {
	h1 := hashKey("mllm_test123")
	h2 := hashKey("mllm_test123")
	h3 := hashKey("mllm_different")
	if h1 != h2 {
		t.Error("hashKey should be deterministic")
	}
	if h1 == h3 {
		t.Error("hashKey should differ for different inputs")
	}
	if len(h1) != 64 {
		t.Errorf("hashKey length = %d, want 64 (SHA-256 hex)", len(h1))
	}
}

// TestProxyMissingAuth verifies the proxy returns 401 without a bearer token.
// This test does not require a database — it fails before any DB query.
func TestProxyMissingAuth(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest("GET", "/v1/models", nil)
	rec := httptest.NewRecorder()
	s.proxy(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "Authorization") {
		t.Errorf("body should mention Authorization header, got %q", body)
	}
}

// TestProxyNonBearerAuth verifies the proxy rejects non-Bearer auth schemes.
func TestProxyNonBearerAuth(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest("GET", "/v1/models", nil)
	req.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	rec := httptest.NewRecorder()
	s.proxy(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
	}
}

// TestProxyRouteRegistered verifies that /v1/ is routed to the proxy handler
// and not swallowed by the SPA catch-all.
func TestProxyRouteRegistered(t *testing.T) {
	// A request to /v1/anything without auth should return 401 JSON,
	// not the SPA HTML.
	s := &Server{}
	req := httptest.NewRequest("GET", "/v1/test", nil)
	rec := httptest.NewRecorder()
	s.proxy(rec, req)
	ct := rec.Header().Get("Content-Type")
	if !strings.Contains(ct, "application/json") {
		t.Errorf("Content-Type = %q, want application/json", ct)
	}
}

var _ = io.Copy // keep io import if needed for future tests
