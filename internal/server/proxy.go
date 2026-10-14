package server

import (
	"io"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// proxyClient is the HTTP client used for upstream requests. No timeout —
// streaming responses can be long-lived.
var proxyClient = &http.Client{}

// hopHeaders are connection-specific headers that must not be forwarded
// (RFC 7230 §6.1).
var hopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// proxy handles ANY /v1/* — authenticates the virtual key, resolves the
// upstream server, and forwards the request with the real API key. The
// response is streamed back (SSE-compatible).
func (s *Server) proxy(w http.ResponseWriter, r *http.Request) {
	// 1. Extract and authenticate the virtual key.
	key := bearerToken(r)
	if key == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or invalid Authorization header"})
		return
	}

	// 2. Look up the key, its upstream, and decrypt the upstream API key.
	var (
		baseURL        string
		apiKeyEncrypted *string
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT u.base_url, u.api_key_encrypted
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
		hashKey(key),
	).Scan(&baseURL, &apiKeyEncrypted)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or revoked key"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// 3. Decrypt the upstream API key (may be nil — some servers don't need one).
	var apiKey string
	if apiKeyEncrypted != nil {
		apiKey, err = crypto.Decrypt(s.cfg.EncryptionKey, *apiKeyEncrypted)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			return
		}
	}

	// 4. Build the upstream URL: base_url + original path + query.
	target := strings.TrimRight(baseURL, "/") + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	// 5. Create the upstream request, forwarding the body and relevant headers.
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to build upstream request"})
		return
	}
	copyHeaders(upReq.Header, r.Header)
	upReq.Header.Del("Authorization")
	if apiKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	// 6. Send the request.
	resp, err := proxyClient.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream request failed"})
		return
	}
	defer resp.Body.Close()

	// 7. Copy response headers (minus hop-by-hop) and status.
	dstHeader := w.Header()
	for k, vv := range resp.Header {
		if isHopHeader(k) {
			continue
		}
		for _, v := range vv {
			dstHeader.Add(k, v)
		}
	}
	// Disable response buffering for SSE / streaming.
	dstHeader.Set("X-Accel-Buffering", "no")
	w.WriteHeader(resp.StatusCode)

	// 8. Stream the response body. Flush after each write so SSE events
	// reach the client immediately.
	flushCopy(w, resp.Body)
}

// bearerToken extracts the token from an "Authorization: Bearer <token>" header.
func bearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if h == "" {
		return ""
	}
	parts := strings.SplitN(h, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	return strings.TrimSpace(parts[1])
}

// copyHeaders copies headers from src to dst, skipping hop-by-hop headers.
func copyHeaders(dst, src http.Header) {
	for k, vv := range src {
		if isHopHeader(k) {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func isHopHeader(name string) bool {
	for _, h := range hopHeaders {
		if strings.EqualFold(name, h) {
			return true
		}
	}
	return false
}

// flushCopy copies from src to dst, flushing after each write so that
// streaming responses (SSE) are delivered to the client in real time.
func flushCopy(w http.ResponseWriter, src io.Reader) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			w.Write(buf[:n])
			if canFlush {
				flusher.Flush()
			}
		}
		if err != nil {
			return
		}
	}
}
