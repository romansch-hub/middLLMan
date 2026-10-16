package server

import (
	"fmt"
	"io"
	"log"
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

	// 2. Look up the key, its upstream, owner info, QoS settings (v2.5 B1
	// rate limits, B2 concurrency cap, D1 shadow flags), and decrypt the
	// upstream API key.
	var (
		baseURL         string
		apiKeyEncrypted *string
		keyID           int64
		ownerType       string
		ownerID         int64
		upstreamID      int64
		keyRPM          *int64
		keyTPM          *int64
		teamRPM         *int64
		teamTPM         *int64
		keyMaxParallel  *int64
		teamMaxParallel *int64
		keyShadow       bool
		teamShadow      bool
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT u.base_url, u.api_key_encrypted, k.id,
		        CASE WHEN k.team_id IS NOT NULL THEN 'team' ELSE 'user' END,
		        COALESCE(k.team_id, k.user_id), k.upstream_server_id,
		        k.rpm_limit, k.tpm_limit, t.rpm_limit, t.tpm_limit,
		        k.max_parallel_requests, t.max_parallel_requests,
		        k.rate_limit_shadow, COALESCE(t.rate_limit_shadow, false)
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 LEFT JOIN teams t ON t.id = k.team_id
		 WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
		hashKey(key),
	).Scan(&baseURL, &apiKeyEncrypted, &keyID, &ownerType, &ownerID, &upstreamID,
		&keyRPM, &keyTPM, &teamRPM, &teamTPM,
		&keyMaxParallel, &teamMaxParallel, &keyShadow, &teamShadow)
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

	// 3b. Read the request body once, up front: the rate-limit admission
	// check needs the prompt-token estimate (and the v2 guardrail stage
	// will inspect/rewrite the body before forwarding).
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

	// 3c. Rate limits (v2.5 B1): TPM primary, RPM secondary — key first,
	// team fallback. Runs before the hard cap and the QoS queue so abusive
	// traffic never burns a fair-share slot. With rate-limit shadow mode
	// (v2.5 D1) a would-be rejection is logged and the request is allowed.
	teamID := int64(0)
	if ownerType == "team" {
		teamID = ownerID
	}
	rateShadow := keyShadow || teamShadow
	rpmScope, rpmLimit, tpmScope, tpmLimit := resolveRateLimits(keyID, teamID, keyRPM, keyTPM, teamRPM, teamTPM)
	// chargeScope is the TPM bucket the post-response exact-charge correction
	// lands in. A shadow-allowed request was never admitted, so its charge
	// must not pollute the window the shadow verdicts are computed against.
	chargeScope := tpmScope
	if rej := s.ratelimits.admit(rpmScope, rpmLimit, tpmScope, tpmLimit, promptEstimate, time.Now()); rej != nil {
		if rateShadow {
			log.Printf("qos: shadow rate-limit verdict: key=%d kind=%s limit=%d remaining=%d reset=%d (request allowed)",
				keyID, rej.Kind, rej.Limit, rej.Remaining, rej.ResetUnix)
			chargeScope = ""
		} else {
			writeLimitRejection(w, rej.Limit, rej.Remaining, rej.ResetUnix, rej.RetryAfterSec,
				fmt.Sprintf("rate limit exceeded (%s)", rej.Kind))
			return
		}
	}

	// 3d. Resolve the dispatcher (the concurrency-cap check below needs its
	// in-flight counters) and the effective concurrency cap (v2.5 B2): key
	// first, team fallback.
	dispatcher, err := s.qos.getDispatcher(r.Context(), upstreamID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	concScope, concLimit := resolveScopedLimit(keyID, teamID, keyMaxParallel, teamMaxParallel)

	// 3e. Concurrency cap (v2.5 B2, the LiteLLM max_parallel_requests
	// analog): the dispatcher counts in-flight (dispatched) requests per
	// scope; at the cap the request is rejected with 429 + Retry-After.
	// Shadowed like the rate limits above (D1). The cap applies to the
	// queued path only — queue_bypass forwards directly and is not counted.
	if concLimit > 0 && int64(dispatcher.inFlightForScope(concScope)) >= concLimit {
		if rateShadow {
			log.Printf("qos: shadow concurrency verdict: key=%d scope=%s limit=%d (request allowed)",
				keyID, concScope, concLimit)
		} else {
			writeLimitRejection(w, concLimit, 0, time.Now().Add(time.Second).Unix(), 1,
				"concurrency limit exceeded (max_parallel_requests)")
			return
		}
	}

	// 3f. QoS: hard-cap check (v2.5 B3 per-key budgets resolve key first,
	// team fallback), then queue through the dispatcher.
	if rej, err := checkHardCap(r.Context(), s.pool, keyID, ownerType, ownerID); err == nil && rej != nil {
		if rej.Shadow {
			log.Printf("qos: shadow hard-cap verdict: owner=%s/%d limit=%d reset=%d (request allowed)",
				ownerType, ownerID, rej.Limit, rej.ResetUnix)
		} else {
			writeLimitRejection(w, rej.Limit, rej.Remaining, rej.ResetUnix, rej.RetryAfterSec, "hard budget cap exceeded")
			return
		}
	}

	if dispatcher.bypass {
		// Queue bypass: forward directly (rate limits still applied above).
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID, reqBody, chargeScope)
		return
	}

	// Compute the static fair-share weight and enqueue. The dispatcher
	// adds the aging bonus dynamically while the request waits, so
	// long-queued requests gain priority over fresher arrivals.
	weight := computeOwnerWeight(r.Context(), s.pool, keyID, ownerType, ownerID, 0)

	// The delivery closure sets the queue headers from the dispatcher's
	// goroutine: setting them from this handler would race the dispatcher
	// (which may already be delivering) and its position updates. It takes
	// the queued request as a parameter so delivery never races this
	// goroutine's assignment of it.
	proxyForward := func(q *queuedRequest) {
		w.Header().Set("X-middLLMan-Queue-Position", fmt.Sprintf("%d", dispatcher.position(q)))
		w.Header().Set("X-middLLMan-Weight", fmt.Sprintf("%.4f", weight))
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID, reqBody, chargeScope)
	}

	queued, err := dispatcher.enqueue(r.Context(), weight, ownerType, ownerID, concScope, proxyForward)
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
// reqBody is the pre-read request body; tpmScope is the rate-limit bucket
// the admission reserved prompt tokens in ("" when no TPM limit applies).
func (s *Server) forwardToUpstream(w http.ResponseWriter, r *http.Request, baseURL, apiKey string, keyID int64, ownerType string, ownerID, upstreamID int64, reqBody []byte, tpmScope string) {
	// 4. Prompt-token estimate (from the pre-read body).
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
		s.ratelimits.adjustTokens(tpmScope, usage.Total()-promptEstimate, time.Now())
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
		s.ratelimits.adjustTokens(tpmScope, usage.Total()-promptEstimate, time.Now())
		w.Write(body)
	}
}

// writeLimitRejection writes a 429 with the standard rate-limit header set
// (Kong/LiteLLM convention): Retry-After + X-RateLimit-Limit/Remaining/Reset.
func writeLimitRejection(w http.ResponseWriter, limit, remaining, resetUnix int64, retryAfterSec int, msg string) {
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSec))
	w.Header().Set("X-RateLimit-Limit", strconv.FormatInt(limit, 10))
	w.Header().Set("X-RateLimit-Remaining", strconv.FormatInt(remaining, 10))
	w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(resetUnix, 10))
	writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": msg})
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
