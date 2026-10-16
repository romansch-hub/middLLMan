package server

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/crypto"
)

// proxyClient is the HTTP client used for upstream requests. No timeout —
// streaming responses can be long-lived.
var proxyClient = &http.Client{}

// queueTimeoutRetryAfterSeconds is the Retry-After hint sent with a 503 queue
// wait timeout: the queue stayed saturated for the entire max wait, so the
// client should retry shortly.
const queueTimeoutRetryAfterSeconds = 1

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

	// 2. Look up the key, its upstream, owner info, and decrypt the upstream API key.
	var (
		baseURL         string
		apiKeyEncrypted *string
		keyID           int64
		ownerType       string
		ownerID         int64
		upstreamID      int64
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT u.base_url, u.api_key_encrypted, k.id,
		        CASE WHEN k.team_id IS NOT NULL THEN 'team' ELSE 'user' END,
		        COALESCE(k.team_id, k.user_id), k.upstream_server_id
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
		hashKey(key),
	).Scan(&baseURL, &apiKeyEncrypted, &keyID, &ownerType, &ownerID, &upstreamID)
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

	// 3b. QoS: hard-cap check, then queue through the dispatcher.
	if rej, err := checkHardCap(r.Context(), s.pool, ownerType, ownerID); err == nil && rej != nil {
		// Standard rate-limit rejection semantics (Kong/LiteLLM convention).
		w.Header().Set("Retry-After", strconv.Itoa(rej.RetryAfterSec))
		w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(rej.Limit, 10))
		w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(rej.Remaining, 10))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(rej.ResetUnix, 10))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{
			"error": "hard budget cap exceeded",
		})
		return
	}

	dispatcher, err := s.qos.getDispatcher(r.Context(), upstreamID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	if dispatcher.bypass {
		// Queue bypass: forward directly.
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID)
		return
	}

	// Compute the static fair-share weight and enqueue. The dispatcher
	// adds the aging bonus dynamically while the request waits, so
	// long-queued requests gain priority over fresher arrivals.
	weight := computeOwnerWeight(r.Context(), s.pool, ownerType, ownerID, 0)

	// The delivery closure sets the queue headers from the dispatcher's
	// goroutine: setting them from this handler would race the dispatcher
	// (which may already be delivering) and its position updates. It takes
	// the queued request as a parameter so delivery never races this
	// goroutine's assignment of it.
	proxyForward := func(q *queuedRequest) {
		w.Header().Set("X-middLLMan-Queue-Position", fmt.Sprintf("%d", dispatcher.position(q)))
		w.Header().Set("X-middLLMan-Weight", fmt.Sprintf("%.4f", weight))
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID)
	}

	queued, err := dispatcher.enqueue(r.Context(), weight, ownerType, ownerID, proxyForward)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// Phase 1: wait in the queue. The queue-wait timeout
	// (max_queue_wait_seconds) bounds only this phase — once the request
	// is dispatched, the upstream exchange runs to completion under the
	// request's own context.
	var waitCh <-chan time.Time
	if dispatcher.maxQueueWait > 0 {
		timer := time.NewTimer(dispatcher.maxQueueWait)
		defer timer.Stop()
		waitCh = timer.C
	}

	select {
	case <-queued.dispatched:
		// Dispatched — wait for forwardToUpstream to finish.
		<-queued.done
	case <-waitCh:
		// Still queued at the deadline — unless dispatch raced the timer,
		// in which case the in-flight request must be allowed to proceed.
		select {
		case <-queued.dispatched:
			<-queued.done
		default:
			// Evict the request so it is never dispatched to a dead
			// connection (ghost request), then reject.
			dispatcher.cancel(queued)
			// 503 + Retry-After: the queue stayed saturated for the whole max
			// wait; the client should retry shortly. Kept distinct from a 429
			// "over a limit" rejection.
			w.Header().Set("Retry-After", strconv.Itoa(queueTimeoutRetryAfterSeconds))
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "queue wait timeout"})
		}
	case <-r.Context().Done():
		// Client gone — evict the queued request (ghost request guard).
		dispatcher.cancel(queued)
	}
}

// forwardToUpstream executes the actual upstream request with metering.
// This is called either directly (queue bypass) or by the QoS dispatcher.
func (s *Server) forwardToUpstream(w http.ResponseWriter, r *http.Request, baseURL, apiKey string, keyID int64, ownerType string, ownerID, upstreamID int64) {
	// 4. Read the request body (needed for prompt token estimation and
	// to forward to the upstream).
	var reqBody []byte
	if r.Body != nil {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read request body"})
			return
		}
		r.Body.Close()
		reqBody = body
	}
	promptEstimate := estimatePromptTokens(reqBody)

	// 5. Build the upstream URL: base_url + original path + query.
	target := strings.TrimRight(baseURL, "/") + r.URL.Path
	if r.URL.RawQuery != "" {
		target += "?" + r.URL.RawQuery
	}

	// 6. Create the upstream request, forwarding the body and relevant headers.
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target, strings.NewReader(string(reqBody)))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "failed to build upstream request"})
		return
	}
	copyHeaders(upReq.Header, r.Header)
	upReq.Header.Del("Authorization")
	if apiKey != "" {
		upReq.Header.Set("Authorization", "Bearer "+apiKey)
	}

	// 7. Send the request.
	resp, err := proxyClient.Do(upReq)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "upstream request failed"})
		return
	}
	defer resp.Body.Close()

	// 8. Copy response headers (minus hop-by-hop) and status.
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

	// 9. Stream the response body with metering.
	ctx := r.Context()
	contentType := resp.Header.Get("Content-Type")

	if isStreamingResponse(contentType) {
		// SSE: parse usage from stream, estimate if not present.
		parser := &sseUsageParser{}
		flushCopyMetered(w, resp.Body, parser)
		parser.flush()
		usage := parser.result(promptEstimate)
		recordUsage(ctx, s.pool, keyID, ownerType, ownerID, upstreamID, usage)
	} else {
		// Non-streaming: buffer, parse usage, record, forward.
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return
		}
		usage := Usage{
			PromptTokens:     promptEstimate,
			CompletionTokens: 0,
			Estimated:        true,
		}
		if u := parseUsageFromResponse(body); u != nil {
			usage = *u
		} else if len(body) > 0 {
			// Estimate completion from response size as fallback.
			usage.CompletionTokens = int64(len(body)/4 + 1)
		}
		recordUsage(ctx, s.pool, keyID, ownerType, ownerID, upstreamID, usage)
		w.Write(body)
	}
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

// flushCopyMetered is like flushCopy but also feeds each chunk to the SSE
// usage parser for token metering.
func flushCopyMetered(w http.ResponseWriter, src io.Reader, parser *sseUsageParser) {
	flusher, canFlush := w.(http.Flusher)
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			parser.feed(buf[:n])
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
