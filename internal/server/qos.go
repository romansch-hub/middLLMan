package server

import (
	"container/heap"
	"context"
	"log"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ── Weight function ──────────────────────────────────────────────────

// computeWeight calculates the fair-share priority weight for an owner.
//
//	ratio = tokens consumed this period / budget
//	ratio ≤ 0.5 → weight 1.0 (full priority)
//	0.5 < ratio ≤ 1.0 → linear decay 1.0 → 0.5
//	ratio > 1.0 → linear decay 0.5 → 0.1 (floor at ratio 2.0)
//	priority_multiplier scales the weight
//	reservedShare (v2.5 E1) is an additive floor term: a reserved minimum
//	share whales cannot crowd out, on top of the fair-share decay
//	aging: +0 to +0.5 based on queue wait (up to 10 minutes)
func computeWeight(usageRatio float64, priorityMultiplier float64, queueWait time.Duration, reservedShare float64) float64 {
	var base float64
	switch {
	case usageRatio <= 0.5:
		base = 1.0
	case usageRatio <= 1.0:
		// Linear decay 1.0 → 0.5 over ratio 0.5 → 1.0
		base = 1.0 - 0.5*(usageRatio-0.5)/0.5
	default:
		// Linear decay 0.5 → 0.1 over ratio 1.0 → 2.0
		t := (usageRatio - 1.0) / 1.0
		if t > 1.0 {
			t = 1.0
		}
		base = 0.5 - 0.4*t
	}
	w := base*priorityMultiplier + reservedShare

	w += agingBonus(queueWait)

	if w < 0.01 {
		w = 0.01
	}
	return w
}

// agingBonus returns the SLURM-style age factor: +0 to +0.5 based on queue
// wait, saturating after 10 minutes.
func agingBonus(queueWait time.Duration) float64 {
	if queueWait < 0 {
		queueWait = 0
	}
	f := float64(queueWait) / float64(10*time.Minute)
	if f > 1 {
		f = 1
	}
	return 0.5 * f
}

// effectiveWeight returns a queued request's current weight: the static
// enqueue-time weight plus the aging bonus for time spent waiting. Applying
// aging dynamically (instead of freezing the weight at enqueue) is what lets
// long-waiting requests catch up — the anti-starvation property of the SLURM
// age factor.
func effectiveWeight(req *queuedRequest, now time.Time) float64 {
	return req.weight + agingBonus(now.Sub(req.enqueued))
}

// ── Priority queue ───────────────────────────────────────────────────

// queuedRequest is a request waiting in the QoS queue.
type queuedRequest struct {
	// weight is the static fair-share weight computed at enqueue time
	// (queueWait = 0). The aging bonus is applied dynamically via
	// effectiveWeight, so waiting requests gain priority over time.
	weight    float64
	enqueued  time.Time
	ownerType string
	ownerID   int64
	// scope is the concurrency-cap bucket ("key:<id>" or "team:<id>") used by
	// the v2.5 B2 max_parallel_requests admission check. Empty when no cap
	// applies.
	scope string
	// deliver sends the queued request to the proxy handler. It receives the
	// request itself (not a captured variable) so delivery never races the
	// enqueueing goroutine's assignment.
	deliver func(*queuedRequest)
	// dispatched is closed when the dispatcher pops the request and starts
	// delivery. Once dispatched, the queue-wait timeout no longer applies —
	// the upstream exchange runs to completion under the request's context.
	dispatched chan struct{}
	// done is closed when delivery finishes, or when the request is
	// cancelled while still queued.
	done chan struct{}
	// cancelled is set when the caller gives up while queued (queue-wait
	// timeout or client disconnect); a cancelled request is evicted from
	// the queue and never delivered.
	cancelled atomic.Bool
	// queuePos is the current position (updated while queued).
	queuePos int
	// index for heap.Interface
	index int
}

// priorityQueue is a max-heap of queued requests by weight (FIFO within equal weight).
type priorityQueue []*queuedRequest

func (pq priorityQueue) Len() int { return len(pq) }

func (pq priorityQueue) Less(i, j int) bool {
	now := time.Now()
	wi, wj := effectiveWeight(pq[i], now), effectiveWeight(pq[j], now)
	if wi != wj {
		return wi > wj
	}
	return pq[i].enqueued.Before(pq[j].enqueued)
}

func (pq priorityQueue) Swap(i, j int) {
	pq[i], pq[j] = pq[j], pq[i]
	pq[i].index = i
	pq[j].index = j
}

func (pq *priorityQueue) Push(x any) {
	item := x.(*queuedRequest)
	item.index = len(*pq)
	*pq = append(*pq, item)
}

func (pq *priorityQueue) Pop() any {
	old := *pq
	n := len(old)
	item := old[n-1]
	old[n-1] = nil
	item.index = -1
	*pq = old[:n-1]
	return item
}

// ── Upstream dispatcher ──────────────────────────────────────────────

// upstreamDispatcher manages the priority queue and concurrency limit for
// one upstream server.
type upstreamDispatcher struct {
	upstreamID    int64
	maxConcurrent int
	bypass        bool
	maxQueueWait  time.Duration

	mu       sync.Mutex
	queue    priorityQueue
	inFlight int
	// inFlightByScope counts in-flight (dispatched) requests per
	// concurrency-cap scope (v2.5 B2 max_parallel_requests). Lazily
	// initialized so test-constructed dispatchers need no setup.
	inFlightByScope map[string]int
	cond            *sync.Cond
}

// qosManager manages dispatchers for all upstream servers.
type qosManager struct {
	pool        *pgxpool.Pool
	mu          sync.Mutex
	dispatchers map[int64]*upstreamDispatcher
}

func newQoSManager(pool *pgxpool.Pool) *qosManager {
	return &qosManager{
		pool:        pool,
		dispatchers: make(map[int64]*upstreamDispatcher),
	}
}

// getDispatcher returns the dispatcher for an upstream, creating it if needed.
// It reads the upstream's QoS settings from the DB on first access.
func (m *qosManager) getDispatcher(ctx context.Context, upstreamID int64) (*upstreamDispatcher, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if d, ok := m.dispatchers[upstreamID]; ok {
		return d, nil
	}

	// Load QoS settings from DB.
	var maxConcurrent, maxQueueWaitSecs int
	var bypass bool
	var maxQueueWaitPtr *int
	err := m.pool.QueryRow(ctx,
		`SELECT max_concurrent_requests, queue_bypass, max_queue_wait_seconds
		 FROM upstream_servers WHERE id = $1`, upstreamID,
	).Scan(&maxConcurrent, &bypass, &maxQueueWaitPtr)
	if err != nil {
		return nil, err
	}
	if maxQueueWaitPtr != nil {
		maxQueueWaitSecs = *maxQueueWaitPtr
	}

	d := &upstreamDispatcher{
		upstreamID:    upstreamID,
		maxConcurrent: maxConcurrent,
		bypass:        bypass,
		maxQueueWait:  time.Duration(maxQueueWaitSecs) * time.Second,
	}
	d.cond = sync.NewCond(&d.mu)
	m.dispatchers[upstreamID] = d

	// Start the dispatcher goroutine and the position refresher (keeps
	// reported queue positions and wait times current while requests wait).
	go d.run()
	go d.positionTicker()

	return d, nil
}

// refreshSettings reloads QoS settings from the DB (called when admin updates them).
func (m *qosManager) refreshSettings(ctx context.Context, upstreamID int64) {
	m.mu.Lock()
	d, ok := m.dispatchers[upstreamID]
	m.mu.Unlock()
	if !ok {
		return
	}

	var maxConcurrent int
	var bypass bool
	var maxQueueWaitPtr *int
	err := m.pool.QueryRow(ctx,
		`SELECT max_concurrent_requests, queue_bypass, max_queue_wait_seconds
		 FROM upstream_servers WHERE id = $1`, upstreamID,
	).Scan(&maxConcurrent, &bypass, &maxQueueWaitPtr)
	if err != nil {
		return
	}

	d.mu.Lock()
	d.maxConcurrent = maxConcurrent
	d.bypass = bypass
	if maxQueueWaitPtr != nil {
		d.maxQueueWait = time.Duration(*maxQueueWaitPtr) * time.Second
	} else {
		d.maxQueueWait = 0
	}
	d.mu.Unlock()
	d.cond.Broadcast()
}

// run is the dispatcher loop: it pops the highest-weight request whenever
// a concurrency slot is available.
func (d *upstreamDispatcher) run() {
	for {
		d.mu.Lock()
		for d.inFlight >= d.maxConcurrent && d.maxConcurrent > 0 || len(d.queue) == 0 {
			if len(d.queue) == 0 && (d.maxConcurrent == 0 || d.inFlight < d.maxConcurrent) {
				// Nothing to do; wait for new requests or slot availability.
			}
			if len(d.queue) == 0 {
				d.cond.Wait()
				continue
			}
			if d.maxConcurrent > 0 && d.inFlight >= d.maxConcurrent {
				d.cond.Wait()
				continue
			}
			break
		}

		if len(d.queue) == 0 {
			d.mu.Unlock()
			continue
		}

		// Pop highest-weight request.
		item := heap.Pop(&d.queue).(*queuedRequest)
		d.countSlot(item)
		d.updatePositions()
		d.mu.Unlock()

		// Dispatch in a separate goroutine so the loop can continue.
		go func(req *queuedRequest) {
			close(req.dispatched)
			if req.cancelled.Load() {
				// Evicted between pop and delivery start — never deliver a
				// request whose caller is already gone.
				d.releaseSlot(req)
				close(req.done)
				return
			}
			req.deliver(req)
			d.releaseSlot(req)
			close(req.done)
		}(item)
	}
}

// countSlot increments the in-flight counters for a popped request (must
// hold the lock).
func (d *upstreamDispatcher) countSlot(req *queuedRequest) {
	d.inFlight++
	if req.scope != "" {
		if d.inFlightByScope == nil {
			d.inFlightByScope = make(map[string]int)
		}
		d.inFlightByScope[req.scope]++
	}
}

// releaseSlot decrements the in-flight counters after delivery finishes (or
// the request is evicted at pop time) and wakes the dispatcher loop.
func (d *upstreamDispatcher) releaseSlot(req *queuedRequest) {
	d.mu.Lock()
	d.inFlight--
	if req.scope != "" && d.inFlightByScope != nil {
		d.inFlightByScope[req.scope]--
		if d.inFlightByScope[req.scope] <= 0 {
			delete(d.inFlightByScope, req.scope)
		}
	}
	d.mu.Unlock()
	d.cond.Broadcast()
}

// enqueue adds a request to the queue. The returned request's dispatched
// channel closes when it leaves the queue and its done channel closes when
// delivery finishes (or the request is cancelled while queued). scope is the
// concurrency-cap bucket the request counts against once dispatched ("" when
// no cap applies). If ctx is cancelled while the request is still queued, the
// request is evicted — a queued request whose caller is gone must never be
// dispatched (ghost request).
func (d *upstreamDispatcher) enqueue(ctx context.Context, weight float64, ownerType string, ownerID int64, scope string, deliver func(*queuedRequest)) (*queuedRequest, error) {
	req := &queuedRequest{
		weight:     weight,
		enqueued:   time.Now(),
		ownerType:  ownerType,
		ownerID:    ownerID,
		scope:      scope,
		deliver:    deliver,
		dispatched: make(chan struct{}),
		done:       make(chan struct{}),
	}

	d.mu.Lock()
	heap.Push(&d.queue, req)
	d.updatePositions()
	d.mu.Unlock()
	d.cond.Broadcast()

	go func() {
		select {
		case <-ctx.Done():
			d.cancel(req)
		case <-req.done:
		}
	}()

	return req, nil
}

// cancel evicts a queued request so it is never delivered: the request is
// removed from the queue (if still queued) and its wait channels are closed.
// A request that is already in flight is left alone — its delivery owns the
// done channel, and the caller's context cancellation aborts the upstream
// exchange. Idempotent.
func (d *upstreamDispatcher) cancel(req *queuedRequest) {
	if req.cancelled.Swap(true) {
		return
	}
	d.mu.Lock()
	stillQueued := req.index >= 0
	if stillQueued {
		heap.Remove(&d.queue, req.index)
		d.updatePositions()
	}
	d.mu.Unlock()
	if stillQueued {
		d.cond.Broadcast()
		close(req.dispatched)
		close(req.done)
	}
}

// positionTicker refreshes queue positions once per second so positions and
// wait times reported to clients and the dashboard stay current even when no
// dispatches are happening.
func (d *upstreamDispatcher) positionTicker() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for range ticker.C {
		d.mu.Lock()
		d.updatePositions()
		d.mu.Unlock()
	}
}

// updatePositions recalculates queue positions by effective weight (rank 1 =
// dispatched next), so positions reflect aging rather than the heap's internal
// array order (must hold lock).
func (d *upstreamDispatcher) updatePositions() {
	now := time.Now()
	sorted := make([]*queuedRequest, len(d.queue))
	copy(sorted, d.queue)
	sort.SliceStable(sorted, func(i, j int) bool {
		wi, wj := effectiveWeight(sorted[i], now), effectiveWeight(sorted[j], now)
		if wi != wj {
			return wi > wj
		}
		return sorted[i].enqueued.Before(sorted[j].enqueued)
	})
	for i, item := range sorted {
		item.queuePos = i + 1
	}
}

// queueDepth returns the current queue depth.
func (d *upstreamDispatcher) queueDepth() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queue)
}

// position returns the request's current queue position (1 = dispatched
// next). For a dispatched request this is the position it held when popped.
func (d *upstreamDispatcher) position(req *queuedRequest) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return req.queuePos
}

// inFlightCount returns the current in-flight count.
func (d *upstreamDispatcher) inFlightCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inFlight
}

// inFlightForScope returns how many requests in a concurrency-cap scope are
// currently dispatched (executing). Used by the v2.5 B2 max_parallel_requests
// admission check.
func (d *upstreamDispatcher) inFlightForScope(scope string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inFlightByScope[scope]
}

// ownerSnapshot returns per-owner queue aggregates: how many requests each
// owner has queued, the best (smallest) queue position among them, and the
// longest wait. Sorted by longest wait first (most urgent owner on top).
func (d *upstreamDispatcher) ownerSnapshot() []ownerQueueStatus {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	type ownerKey struct {
		ownerType string
		ownerID   int64
	}
	agg := map[ownerKey]*ownerQueueStatus{}
	for _, req := range d.queue {
		k := ownerKey{req.ownerType, req.ownerID}
		a, ok := agg[k]
		if !ok {
			a = &ownerQueueStatus{
				OwnerType:   req.ownerType,
				OwnerID:     req.ownerID,
				MinPosition: req.queuePos,
				MaxWaitSecs: now.Sub(req.enqueued).Seconds(),
			}
			agg[k] = a
		}
		a.Queued++
		if req.queuePos < a.MinPosition {
			a.MinPosition = req.queuePos
		}
		if wait := now.Sub(req.enqueued).Seconds(); wait > a.MaxWaitSecs {
			a.MaxWaitSecs = wait
		}
	}

	out := make([]ownerQueueStatus, 0, len(agg))
	for _, a := range agg {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MaxWaitSecs != out[j].MaxWaitSecs {
			return out[i].MaxWaitSecs > out[j].MaxWaitSecs
		}
		if out[i].OwnerType != out[j].OwnerType {
			return out[i].OwnerType < out[j].OwnerType
		}
		return out[i].OwnerID < out[j].OwnerID
	})
	return out
}

// ── Consumption and budget queries ───────────────────────────────────

// periodStart returns the start of the current budget period.
func periodStart(period string, now time.Time) time.Time {
	if period == "daily" {
		return time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	}
	// monthly
	return time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// periodReset returns the time the current budget period ends (when the
// consumption counters reset).
func periodReset(period string, now time.Time) time.Time {
	reset := periodStart(period, now)
	if period == "daily" {
		return reset.Add(24 * time.Hour)
	}
	return reset.AddDate(0, 1, 0)
}

// getConsumption returns total tokens consumed by an owner in the current
// period. Key-scope budgets (v2.5 B3) read consumption via virtual_key_id
// (indexed); team/user budgets via (owner_type, owner_id).
func getConsumption(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64, period string) (int64, error) {
	start := periodStart(period, time.Now())
	var total int64
	var err error
	if ownerType == "key" {
		err = pool.QueryRow(ctx,
			`SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)
			 FROM usage_events
			 WHERE virtual_key_id = $1 AND created_at >= $2`,
			ownerID, start,
		).Scan(&total)
	} else {
		err = pool.QueryRow(ctx,
			`SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)
			 FROM usage_events
			 WHERE owner_type = $1 AND owner_id = $2 AND created_at >= $3`,
			ownerType, ownerID, start,
		).Scan(&total)
	}
	return total, err
}

// getBudget loads the budget for an owner. Returns (nil, nil) if no budget
// is set.
func getBudget(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64) (*budget, error) {
	var b budget
	err := pool.QueryRow(ctx,
		`SELECT id, owner_type, owner_id, tokens_limit, period, hard_cap_tokens,
		        priority_multiplier, shadow, reserved_share, priority_tier, created_at
		 FROM budgets WHERE owner_type = $1 AND owner_id = $2`,
		ownerType, ownerID,
	).Scan(&b.ID, &b.OwnerType, &b.OwnerID, &b.TokensLimit, &b.Period,
		&b.HardCapTokens, &b.PriorityMultiplier, &b.Shadow, &b.ReservedShare,
		&b.PriorityTier, &b.CreatedAt)
	if err == pgx.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// resolveBudget loads the effective budget for a request (v2.5 B3): a budget
// owned by the virtual key wins; otherwise the request owner's (team/user)
// budget applies — the same key-first/team-fallback precedence as the rate
// limits. keyID is 0 for callers that only have an owner (admin listing).
func resolveBudget(ctx context.Context, pool *pgxpool.Pool, keyID int64, ownerType string, ownerID int64) (*budget, error) {
	if keyID != 0 {
		b, err := getBudget(ctx, pool, "key", keyID)
		if err != nil {
			return nil, err
		}
		if b != nil {
			return b, nil
		}
	}
	return getBudget(ctx, pool, ownerType, ownerID)
}

// budget is the API representation of a budget.
type budget struct {
	ID                 int64   `json:"id"`
	OwnerType          string  `json:"owner_type"`
	OwnerID            int64   `json:"owner_id"`
	OwnerName          string  `json:"owner_name,omitempty"`
	TokensLimit        int64   `json:"tokens_limit"`
	Period             string  `json:"period"`
	HardCapTokens      *int64  `json:"hard_cap_tokens"`
	PriorityMultiplier float64 `json:"priority_multiplier"`
	// ReservedShare is the v2.5 E1 reserved minimum share (gated
	// `qos_reservations`): an additive floor term in the fair-share weight.
	ReservedShare float64 `json:"reserved_share"`
	// PriorityTier is the v2.5 E3 tier name assigned via the Teams API
	// (NULL when the row carries only a custom multiplier).
	PriorityTier *string `json:"priority_tier"`
	// Shadow is the v2.5 D1 shadow flag: a would-be rejection is logged,
	// the request is allowed.
	Shadow        bool      `json:"shadow"`
	CreatedAt     time.Time `json:"created_at"`
	Consumed      int64     `json:"consumed,omitempty"`
	UsageRatio    float64   `json:"usage_ratio,omitempty"`
	CurrentWeight float64   `json:"current_weight,omitempty"`
}

// hardCapRejection describes a hard-cap rejection with the standard
// rate-limit response headers (Kong/LiteLLM convention).
type hardCapRejection struct {
	Limit         int64 // hard_cap_tokens
	Remaining     int64 // always 0 — the owner is at or over the cap
	ResetUnix     int64 // unix time when the budget period resets
	RetryAfterSec int   // seconds until the period resets
	// Shadow is the budget's D1 flag: the proxy logs the verdict and allows
	// the request instead of rejecting.
	Shadow bool
}

// checkHardCap returns a hardCapRejection if the effective budget (v2.5 B3:
// key budget wins, owner budget is the fallback) is at or over its hard cap,
// or nil if the owner is within limits.
func checkHardCap(ctx context.Context, pool *pgxpool.Pool, keyID int64, ownerType string, ownerID int64) (*hardCapRejection, error) {
	b, err := resolveBudget(ctx, pool, keyID, ownerType, ownerID)
	if err != nil || b == nil || b.HardCapTokens == nil {
		return nil, err
	}
	consumed, err := getConsumption(ctx, pool, b.OwnerType, b.OwnerID, b.Period)
	if err != nil {
		return nil, err
	}
	if consumed < *b.HardCapTokens {
		return nil, nil
	}
	// Retry-After: seconds until the period resets.
	now := time.Now()
	reset := periodReset(b.Period, now)
	return &hardCapRejection{
		Limit:         *b.HardCapTokens,
		Remaining:     0,
		ResetUnix:     reset.Unix(),
		RetryAfterSec: int(reset.Sub(now).Seconds()),
		Shadow:        b.Shadow,
	}, nil
}

// computeOwnerWeight calculates the current fair-share weight for an owner
// (v2.5 B3: the key's budget wins, the team's is the fallback). A budget with
// tokens_limit = 0 is "unlimited" — the row exists to carry the priority
// tier (E3), so the multiplier scales full priority. reservationsEnabled
// (v2.5 E1, license `qos_reservations`) adds the row's reserved_share as a
// floor term; without the license the reservation is ignored.
func computeOwnerWeight(ctx context.Context, pool *pgxpool.Pool, keyID int64, ownerType string, ownerID int64, queueWait time.Duration, reservationsEnabled bool) float64 {
	b, err := resolveBudget(ctx, pool, keyID, ownerType, ownerID)
	if err != nil || b == nil {
		return 1.0 // no budget = full priority
	}
	reserved := 0.0
	if reservationsEnabled {
		reserved = b.ReservedShare
	}
	if b.TokensLimit <= 0 {
		// Unlimited budget carrying only a tier: the multiplier scales full
		// priority (same floor as computeWeight).
		w := b.PriorityMultiplier + reserved
		if w < 0.01 {
			w = 0.01
		}
		return w
	}
	consumed, err := getConsumption(ctx, pool, b.OwnerType, b.OwnerID, b.Period)
	if err != nil {
		return 1.0
	}
	ratio := float64(consumed) / float64(b.TokensLimit)
	return computeWeight(ratio, b.PriorityMultiplier, queueWait, reserved)
}

// ── QoS status (for dashboard) ───────────────────────────────────────

// qosStatus is the live view returned by GET /api/admin/qos.
type qosStatus struct {
	Upstreams []upstreamQoSStatus `json:"upstreams"`
}

type upstreamQoSStatus struct {
	UpstreamID       int64              `json:"upstream_id"`
	Name             string             `json:"name"`
	QueueDepth       int                `json:"queue_depth"`
	InFlight         int                `json:"in_flight"`
	MaxConcurrent    int                `json:"max_concurrent"`
	QueueBypass      bool               `json:"queue_bypass"`
	MaxQueueWaitSecs *int               `json:"max_queue_wait_seconds"`
	Owners           []ownerQueueStatus `json:"owners"`
}

// ownerQueueStatus is the per-owner live queue view for the QoS dashboard.
type ownerQueueStatus struct {
	OwnerType   string  `json:"owner_type"`
	OwnerID     int64   `json:"owner_id"`
	OwnerName   string  `json:"owner_name,omitempty"`
	Queued      int     `json:"queued"`
	MinPosition int     `json:"min_position"`
	MaxWaitSecs float64 `json:"max_wait_seconds"`
}

// logQos periodically logs queue status (optional, for debugging).
func logQos(m *qosManager) {
	ticker := time.NewTicker(60 * time.Second)
	go func() {
		for range ticker.C {
			m.mu.Lock()
			for _, d := range m.dispatchers {
				depth := d.queueDepth()
				inFlight := d.inFlightCount()
				if depth > 0 || inFlight > 0 {
					log.Printf("qos: upstream %d: queue=%d in_flight=%d max_concurrent=%d",
						d.upstreamID, depth, inFlight, d.maxConcurrent)
				}
			}
			m.mu.Unlock()
		}
	}()
}

var _ = http.StatusOK // keep net/http import
