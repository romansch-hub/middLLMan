package server

import (
	"container/heap"
	"context"
	"log"
	"net/http"
	"sync"
	"time"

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
//	aging: +0 to +0.5 based on queue wait (up to 10 minutes)
func computeWeight(usageRatio float64, priorityMultiplier float64, queueWait time.Duration) float64 {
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
	w := base * priorityMultiplier

	// Aging: effective weight grows with queue wait, up to +0.5 over 10 minutes.
	agingFactor := float64(queueWait) / float64(10*time.Minute)
	if agingFactor > 1.0 {
		agingFactor = 1.0
	}
	w += 0.5 * agingFactor

	if w < 0.01 {
		w = 0.01
	}
	return w
}

// ── Priority queue ───────────────────────────────────────────────────

// queuedRequest is a request waiting in the QoS queue.
type queuedRequest struct {
	weight    float64
	enqueued  time.Time
	ownerType string
	ownerID   int64
	// deliver sends the queued request to the proxy handler.
	deliver func()
	// done is closed when the request is dispatched or cancelled.
	done chan struct{}
	// queuePos is the current position (updated while queued).
	queuePos int
	// index for heap.Interface
	index int
}

// priorityQueue is a max-heap of queued requests by weight (FIFO within equal weight).
type priorityQueue []*queuedRequest

func (pq priorityQueue) Len() int { return len(pq) }

func (pq priorityQueue) Less(i, j int) bool {
	if pq[i].weight != pq[j].weight {
		return pq[i].weight > pq[j].weight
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
	cond     *sync.Cond
}

// qosManager manages dispatchers for all upstream servers.
type qosManager struct {
	pool       *pgxpool.Pool
	mu         sync.Mutex
	dispatchers map[int64]*upstreamDispatcher
}

func newQoSManager(pool *pgxpool.Pool) *qosManager {
	return &qosManager{
		pool:       pool,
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

	// Start the dispatcher goroutine.
	go d.run()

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
		d.inFlight++
		d.mu.Unlock()

		// Dispatch in a separate goroutine so the loop can continue.
		go func(req *queuedRequest) {
			req.deliver()
			d.mu.Lock()
			d.inFlight--
			d.mu.Unlock()
			d.cond.Broadcast()
			close(req.done)
		}(item)
	}
}

// enqueue adds a request to the queue. Returns the queued request and a
// channel that is closed when the request is dispatched.
func (d *upstreamDispatcher) enqueue(ctx context.Context, weight float64, ownerType string, ownerID int64, deliver func()) (*queuedRequest, error) {
	req := &queuedRequest{
		weight:    weight,
		enqueued:  time.Now(),
		ownerType: ownerType,
		ownerID:   ownerID,
		deliver:   deliver,
		done:      make(chan struct{}),
	}

	d.mu.Lock()
	heap.Push(&d.queue, req)
	d.updatePositions()
	d.mu.Unlock()
	d.cond.Broadcast()

	return req, nil
}

// updatePositions recalculates queue positions (must hold lock).
func (d *upstreamDispatcher) updatePositions() {
	for i, item := range d.queue {
		item.queuePos = i + 1
	}
}

// queueDepth returns the current queue depth.
func (d *upstreamDispatcher) queueDepth() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.queue)
}

// inFlightCount returns the current in-flight count.
func (d *upstreamDispatcher) inFlightCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.inFlight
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

// getConsumption returns total tokens consumed by an owner in the current period.
func getConsumption(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64, period string) (int64, error) {
	start := periodStart(period, time.Now())
	var total int64
	err := pool.QueryRow(ctx,
		`SELECT COALESCE(SUM(prompt_tokens + completion_tokens), 0)
		 FROM usage_events
		 WHERE owner_type = $1 AND owner_id = $2 AND created_at >= $3`,
		ownerType, ownerID, start,
	).Scan(&total)
	return total, err
}

// getBudget loads the budget for an owner. Returns nil if no budget is set.
func getBudget(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64) (*budget, error) {
	var b budget
	err := pool.QueryRow(ctx,
		`SELECT id, owner_type, owner_id, tokens_limit, period, hard_cap_tokens,
		        priority_multiplier, created_at
		 FROM budgets WHERE owner_type = $1 AND owner_id = $2`,
		ownerType, ownerID,
	).Scan(&b.ID, &b.OwnerType, &b.OwnerID, &b.TokensLimit, &b.Period,
		&b.HardCapTokens, &b.PriorityMultiplier, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &b, nil
}

// budget is the API representation of a budget.
type budget struct {
	ID                 int64      `json:"id"`
	OwnerType          string     `json:"owner_type"`
	OwnerID            int64      `json:"owner_id"`
	OwnerName          string     `json:"owner_name,omitempty"`
	TokensLimit        int64      `json:"tokens_limit"`
	Period             string     `json:"period"`
	HardCapTokens      *int64     `json:"hard_cap_tokens"`
	PriorityMultiplier float64    `json:"priority_multiplier"`
	CreatedAt          time.Time  `json:"created_at"`
	Consumed           int64      `json:"consumed,omitempty"`
	UsageRatio         float64    `json:"usage_ratio,omitempty"`
	CurrentWeight      float64    `json:"current_weight,omitempty"`
}

// checkHardCap returns a Retry-After duration if the owner is over their
// hard cap, or 0 if they are within limits.
func checkHardCap(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64) (int, error) {
	b, err := getBudget(ctx, pool, ownerType, ownerID)
	if err != nil || b == nil || b.HardCapTokens == nil {
		return 0, err
	}
	consumed, err := getConsumption(ctx, pool, ownerType, ownerID, b.Period)
	if err != nil {
		return 0, err
	}
	if consumed >= *b.HardCapTokens {
		// Retry-After: seconds until period resets.
		now := time.Now()
		reset := periodStart(b.Period, now)
		if b.Period == "daily" {
			reset = reset.Add(24 * time.Hour)
		} else {
			reset = reset.AddDate(0, 1, 0)
		}
		return int(reset.Sub(now).Seconds()), nil
	}
	return 0, nil
}

// computeOwnerWeight calculates the current fair-share weight for an owner.
func computeOwnerWeight(ctx context.Context, pool *pgxpool.Pool, ownerType string, ownerID int64, queueWait time.Duration) float64 {
	b, err := getBudget(ctx, pool, ownerType, ownerID)
	if err != nil || b == nil || b.TokensLimit <= 0 {
		return 1.0 // no budget = full priority
	}
	consumed, err := getConsumption(ctx, pool, ownerType, ownerID, b.Period)
	if err != nil {
		return 1.0
	}
	ratio := float64(consumed) / float64(b.TokensLimit)
	return computeWeight(ratio, b.PriorityMultiplier, queueWait)
}

// ── QoS status (for dashboard) ───────────────────────────────────────

// qosStatus is the live view returned by GET /api/admin/qos.
type qosStatus struct {
	Upstreams []upstreamQoSStatus `json:"upstreams"`
}

type upstreamQoSStatus struct {
	UpstreamID       int64   `json:"upstream_id"`
	Name             string  `json:"name"`
	QueueDepth       int     `json:"queue_depth"`
	InFlight         int     `json:"in_flight"`
	MaxConcurrent    int     `json:"max_concurrent"`
	QueueBypass      bool    `json:"queue_bypass"`
	MaxQueueWaitSecs *int    `json:"max_queue_wait_seconds"`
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
