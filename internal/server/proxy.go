package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/romansch-hub/middLLMan/internal/crypto"
	"github.com/romansch-hub/middLLMan/internal/guardrails"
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
		quarantined     bool
		keyAllowlist    []string
		teamAllowlist   []string
	)
	err := s.pool.QueryRow(r.Context(),
		`SELECT u.base_url, u.api_key_encrypted, k.id,
		        CASE WHEN k.team_id IS NOT NULL THEN 'team' ELSE 'user' END,
		        COALESCE(k.team_id, k.user_id), k.upstream_server_id,
		        k.rpm_limit, k.tpm_limit, t.rpm_limit, t.tpm_limit,
		        k.max_parallel_requests, t.max_parallel_requests,
		        k.rate_limit_shadow, COALESCE(t.rate_limit_shadow, false),
		        u.quarantined, k.model_allowlist, t.model_allowlist
		 FROM virtual_keys k
		 JOIN upstream_servers u ON u.id = k.upstream_server_id
		 LEFT JOIN teams t ON t.id = k.team_id
		 WHERE k.key_hash = $1 AND k.revoked_at IS NULL`,
		hashKey(key),
	).Scan(&baseURL, &apiKeyEncrypted, &keyID, &ownerType, &ownerID, &upstreamID,
		&keyRPM, &keyTPM, &teamRPM, &teamTPM,
		&keyMaxParallel, &teamMaxParallel, &keyShadow, &teamShadow,
		&quarantined, &keyAllowlist, &teamAllowlist)
	if err == pgx.ErrNoRows {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or revoked key"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}

	// 2b. Audit + security stage (v2): every authenticated request gets one
	// audit_events row, written on return — including rejections below. The
	// write uses a detached context so it survives client disconnects.
	audit := newAuditRecord(keyID, upstreamID, ownerType, ownerID, r.Method, r.URL.Path)
	defer func() { audit.write(context.WithoutCancel(r.Context()), s.pool) }()

	teamID := int64(0)
	if ownerType == "team" {
		teamID = ownerID
	}

	// A quarantined upstream rejects all traffic with 503.
	if quarantined {
		audit.addVerdict(guardrails.VerdictBlock, []string{"quarantine"})
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "upstream quarantined by administrator"})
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

	// 3b2. Model allowlist (v2): the key's list wins over its team's; NULL
	// (no list anywhere) allows every model. The model name also feeds the
	// catalog's observed-model registry, the audit row, and per-model usage
	// attribution (v3 inventory).
	model := extractModelName(reqBody)
	if model != "" {
		if s.models != nil {
			s.models.observe(upstreamID, model)
		}
		audit.model = model
		allowlist := keyAllowlist
		if len(allowlist) == 0 {
			allowlist = teamAllowlist
		}
		if len(allowlist) > 0 && !containsString(allowlist, model) {
			audit.addVerdict(guardrails.VerdictBlock, []string{"model_allowlist"})
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "model not allowed for this key"})
			return
		}
	}

	// 3b2b. Behavioral specifications (v3 M5): per key/team limits —
	// max_tokens_per_request (413) and allowed-hours window (403). A key
	// spec wins over its team's. Runs after the model allowlist, before the
	// guardrail inspection, so a spec rejection never burns rate-limit or
	// queue budget. Without the `nl_policies` feature specs are not enforced.
	if s.cachedLicenseStatus().HasFeature("nl_policies") {
		if status, kind, msg, reject := s.behavioralSpecCheck(r.Context(), keyID, teamID, reqBody); reject {
			audit.addVerdict(guardrails.VerdictBlock, []string{kind})
			writeJSON(w, status, map[string]string{"error": msg})
			return
		}
	}

	// 3b3. Request guardrails (v2): inspect the body against the policies
	// resolved for this key/team/upstream. Block rejects before the request
	// burns any rate-limit or queue budget; mask rewrites the body (and the
	// token estimate) before admission and forwarding.
	gr := proxyGuardrails{audit: audit}
	if len(reqBody) > 0 && int64(len(reqBody)) <= s.cfg.GuardrailsMaxBodyBytes {
		engine, err := s.buildGuardrailEngine(r.Context(), keyID, teamID, upstreamID)
		if err != nil {
			if errors.Is(err, errGuardrailsFailClosed) {
				audit.addVerdict(guardrails.VerdictBlock, []string{"engine_error"})
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "guardrail engine error"})
			} else {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
			}
			return
		}
		gr.engine = engine
		verdict, findings, masked := engine.InspectRequest(reqBody)
		kinds := guardrails.KindsOf(findings)
		audit.addVerdict(verdict, kinds)
		switch verdict {
		case guardrails.VerdictBlock:
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "blocked by guardrail policy", "rules": kinds})
			return
		case guardrails.VerdictMask:
			reqBody = masked
			promptEstimate = estimatePromptTokens(reqBody)
			gr.header = guardrailHeaderValue(verdict, kinds)
		case guardrails.VerdictWarn:
			gr.header = guardrailHeaderValue(verdict, kinds)
		}
	}

	// 3b4. Intent scoring (v3 M6): compare the live request against the
	// owner's behavioral baseline (one indexed row read + arithmetic) and
	// record any deviation as an anomaly event. The configured action
	// decides whether the request is only warned (audit + response header)
	// or blocked with 403. Runs before the rate limits so anomalous traffic
	// never burns rate-limit or queue budget. Without the `intent` feature
	// no scoring happens.
	if s.cachedLicenseStatus().HasFeature("intent") {
		if s.scoreAndRecordIntent(w, r.Context(), ownerType, ownerID, keyID, model, promptEstimate, audit, &gr) {
			return
		}
	}

	// 3c. Rate limits (v2.5 B1): TPM primary, RPM secondary — key first,
	// team fallback. Runs before the hard cap and the QoS queue so abusive
	// traffic never burns a fair-share slot. With rate-limit shadow mode
	// (v2.5 D1) a would-be rejection is logged and the request is allowed.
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

	// 3f2. Upstream-spend budget (v2.5 E2, license `upstream_budgets`): a
	// platform-side cap on what may be spent on this upstream (optionally
	// per model) — distinct from per-tenant budgets. Applies even on queue
	// bypass; fails open on a DB error.
	if s.cachedLicenseStatus().HasFeature("upstream_budgets") {
		if rej, err := checkUpstreamBudget(r.Context(), s.pool, upstreamID, model); err == nil && rej != nil {
			writeLimitRejection(w, rej.Limit, rej.Remaining, rej.ResetUnix, rej.RetryAfterSec, "upstream spend budget exceeded")
			return
		}
	}

	if dispatcher.bypass {
		// Queue bypass: forward directly (rate limits still applied above).
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID, reqBody, chargeScope, model, gr)
		return
	}

	// Compute the static fair-share weight and enqueue. The dispatcher
	// adds the aging bonus dynamically while the request waits, so
	// long-queued requests gain priority over fresher arrivals. The reserved
	// minimum share (v2.5 E1) is a floor term — enforced only with the
	// `qos_reservations` license.
	weight := computeOwnerWeight(r.Context(), s.pool, keyID, ownerType, ownerID, 0,
		s.cachedLicenseStatus().HasFeature("qos_reservations"))

	// The delivery closure sets the queue headers from the dispatcher's
	// goroutine: setting them from this handler would race the dispatcher
	// (which may already be delivering) and its position updates. It takes
	// the queued request as a parameter so delivery never races this
	// goroutine's assignment of it.
	proxyForward := func(q *queuedRequest) {
		w.Header().Set("X-middLLMan-Queue-Position", fmt.Sprintf("%d", dispatcher.position(q)))
		w.Header().Set("X-middLLMan-Weight", fmt.Sprintf("%.4f", weight))
		s.forwardToUpstream(w, r, baseURL, apiKey, keyID, ownerType, ownerID, upstreamID, reqBody, chargeScope, model, gr)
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
			// If dispatch raced the cancel, the delivery owns the response;
			// waiting for done also keeps the deferred audit write race-free.
			<-queued.done
			// 503 + Retry-After: the queue stayed saturated for the whole max
			// wait; the client should retry shortly. Kept distinct from a 429
			// "over a limit" rejection.
			w.Header().Set("Retry-After", strconv.Itoa(queueTimeoutRetryAfterSeconds))
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "queue wait timeout"})
		}
	case <-r.Context().Done():
		// Client gone — evict the queued request (ghost request guard).
		dispatcher.cancel(queued)
		// If the request was already dispatched, wait for its delivery to
		// finish: the deferred audit write must not race it.
		<-queued.done
	}
}

// proxyGuardrails carries the v2 guardrail state through the proxy pipeline:
// the compiled engine for this request (nil when inspection was skipped),
// the audit row for the request, and the X-middLLMan-Guardrails header value
// computed from the request inspection.
type proxyGuardrails struct {
	engine *guardrails.Engine
	audit  *auditRecord
	header string
}

// forwardToUpstream executes the actual upstream request with metering and
// the v2 response guardrails. This is called either directly (queue bypass)
// or by the QoS dispatcher. reqBody is the pre-read (and possibly masked)
// request body; tpmScope is the rate-limit bucket the admission reserved
// prompt tokens in ("" when no TPM limit applies).
func (s *Server) forwardToUpstream(w http.ResponseWriter, r *http.Request, baseURL, apiKey string, keyID int64, ownerType string, ownerID, upstreamID int64, reqBody []byte, tpmScope, model string, gr proxyGuardrails) {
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

	// 8. Copy response headers (minus hop-by-hop). The guardrail header and
	// any Content-Length fixup are applied below, before WriteHeader.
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

	// 9. Response guardrails (v2): active when the resolved rule set has any
	// response-targeting rule.
	ctx := r.Context()
	contentType := resp.Header.Get("Content-Type")
	responseGuarded := gr.engine != nil && gr.engine.HasRules("response")

	if !isStreamingResponse(contentType) {
		// Non-streaming: buffer, inspect, then forward.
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
		masked := false
		if responseGuarded && int64(len(body)) <= s.cfg.GuardrailsMaxBodyBytes {
			verdict, findings, maskedBody := gr.engine.InspectResponse(body)
			kinds := guardrails.KindsOf(findings)
			gr.audit.addVerdict(verdict, kinds)
			if verdict == guardrails.VerdictBlock {
				// The upstream generated the tokens, so they are metered; the
				// client never sees the body.
				s.settleUsage(ctx, keyID, ownerType, ownerID, upstreamID, tpmScope, promptEstimate, model, usage, gr.audit)
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": "blocked by guardrail policy (response)", "rules": kinds})
				return
			}
			if verdict == guardrails.VerdictMask {
				body = maskedBody
				masked = true
			}
			if verdict >= guardrails.VerdictWarn && gr.header == "" {
				gr.header = guardrailHeaderValue(verdict, kinds)
			}
		}
		if gr.header != "" {
			dstHeader.Set("X-middLLMan-Guardrails", gr.header)
		}
		if masked {
			// Masking changes the byte length: replace the upstream's
			// Content-Length with the rewritten length.
			dstHeader.Set("Content-Length", strconv.Itoa(len(body)))
		}
		// Exfiltration heuristics (v3 M6): completion-volume spike over the
		// owner's baseline, or secret/PII detector hits in the response body.
		// Recorded as anomaly events; the anomaly header is set before the
		// status line goes out.
		if s.cachedLicenseStatus().HasFeature("intent") {
			if s.checkExfiltration(ctx, keyID, ownerType, ownerID, usage.CompletionTokens, body, gr.audit) {
				dstHeader.Set("X-middLLMan-Anomaly", "exfiltration")
			}
		}
		w.WriteHeader(resp.StatusCode)
		s.settleUsage(ctx, keyID, ownerType, ownerID, upstreamID, tpmScope, promptEstimate, model, usage, gr.audit)
		w.Write(body)
		return
	}

	// Streaming (SSE): mask events as they flow. Masking or blocking changes
	// the byte stream, so the upstream's Content-Length must go.
	var masker *sseMasker
	if responseGuarded {
		masker = newSSEMasker(gr.engine, int(s.cfg.GuardrailsMaxBodyBytes))
		if gr.engine.HasMaskRules("response") || gr.engine.HasBlockRules("response") {
			dstHeader.Del("Content-Length")
		}
	}

	// Pre-read the first chunk when response guardrails are active: a masked
	// or warned first event is then reflected in X-middLLMan-Guardrails
	// before the status line is written. Later events rely on the audit row.
	var firstMasked []byte
	if masker != nil {
		first := make([]byte, 32*1024)
		n, err := readFirstChunk(resp.Body, first)
		if n > 0 {
			firstMasked = masker.feed(first[:n])
		}
		if err != nil && err != io.EOF {
			return
		}
		if gr.header == "" && masker.verdict >= guardrails.VerdictWarn {
			gr.header = guardrailHeaderValue(masker.verdict, masker.matched)
		}
	}
	if gr.header != "" {
		dstHeader.Set("X-middLLMan-Guardrails", gr.header)
	}
	w.WriteHeader(resp.StatusCode)

	if masker == nil {
		// SSE: parse usage from stream, estimate if not present.
		parser := &sseUsageParser{}
		flushCopyMetered(w, resp.Body, parser)
		parser.flush()
		usage := parser.result(promptEstimate)
		s.settleUsage(ctx, keyID, ownerType, ownerID, upstreamID, tpmScope, promptEstimate, model, usage, gr.audit)
		// Exfiltration volume check (v3 M6): no body to inspect while
		// streaming, so only the completion-token spike applies. Audit-only;
		// the status line is already out.
		if s.cachedLicenseStatus().HasFeature("intent") {
			s.checkExfiltration(ctx, keyID, ownerType, ownerID, usage.CompletionTokens, nil, gr.audit)
		}
		return
	}

	// Guarded streaming: feed every chunk through the masker, meter the
	// masked bytes, and stop early when the masker terminates the stream
	// (response block: the event is dropped, the stream ends).
	parser := &sseUsageParser{}
	flusher, canFlush := w.(http.Flusher)
	writeMasked := func(b []byte) {
		if len(b) == 0 {
			return
		}
		parser.feed(b)
		w.Write(b)
		if canFlush {
			flusher.Flush()
		}
	}
	writeMasked(firstMasked)
	buf := make([]byte, 32*1024)
	for !masker.terminated {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			writeMasked(masker.feed(buf[:n]))
		}
		if err != nil {
			break
		}
	}
	if !masker.terminated {
		// Trailing event without a terminating blank line.
		writeMasked(masker.flush())
	}
	parser.flush()
	// Fold the stream-wide outcome into the audit row (masked/warned events
	// count even though the stream was not terminated).
	gr.audit.addVerdict(masker.verdict, masker.matched)
	usage := parser.result(promptEstimate)
	s.settleUsage(ctx, keyID, ownerType, ownerID, upstreamID, tpmScope, promptEstimate, model, usage, gr.audit)
	// Exfiltration volume check (v3 M6), audit-only (see above).
	if s.cachedLicenseStatus().HasFeature("intent") {
		s.checkExfiltration(ctx, keyID, ownerType, ownerID, usage.CompletionTokens, nil, gr.audit)
	}
}

// settleUsage stamps the audit row with the final token counts, records the
// usage row (with the requested model, for per-model attribution), and
// corrects the TPM rate-limit window with the exact charge.
func (s *Server) settleUsage(ctx context.Context, keyID int64, ownerType string, ownerID, upstreamID int64, tpmScope string, promptEstimate int64, model string, usage Usage, audit *auditRecord) {
	if audit != nil {
		pt, ct := usage.PromptTokens, usage.CompletionTokens
		audit.promptTokens, audit.completionTokens = &pt, &ct
	}
	recordUsage(ctx, s.pool, keyID, ownerType, ownerID, upstreamID, model, usage)
	s.ratelimits.adjustTokens(tpmScope, usage.Total()-promptEstimate, time.Now())
}

// readFirstChunk reads the first available bytes of a response body (a
// single Read may return less than requested, or (0, nil)).
func readFirstChunk(r io.Reader, buf []byte) (int, error) {
	for {
		n, err := r.Read(buf)
		if n > 0 || err != nil {
			return n, err
		}
	}
}

// extractModelName returns the "model" field of a request body ("" when the
// body is not a JSON object or has no model).
func extractModelName(reqBody []byte) string {
	var req struct {
		Model string `json:"model"`
	}
	if err := json.Unmarshal(reqBody, &req); err != nil {
		return ""
	}
	return req.Model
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
