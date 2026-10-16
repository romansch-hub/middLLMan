package server

import (
	"container/heap"
	"context"
	"math"
	"sync"
	"testing"
	"time"
)

func TestComputeWeight(t *testing.T) {
	tests := []struct {
		name       string
		ratio      float64
		multiplier float64
		queueWait  time.Duration
		minWant    float64
		maxWant    float64
	}{
		{"under half budget", 0.3, 1.0, 0, 1.0, 1.0},
		{"at half budget", 0.5, 1.0, 0, 1.0, 1.0},
		{"at full budget", 1.0, 1.0, 0, 0.5, 0.5},
		{"over budget 1.5x", 1.5, 1.0, 0, 0.3, 0.3},
		{"over budget 2x floor", 2.0, 1.0, 0, 0.1, 0.1},
		{"way over budget", 5.0, 1.0, 0, 0.1, 0.1},
		{"priority multiplier 2x", 0.3, 2.0, 0, 2.0, 2.0},
		{"priority multiplier 0.5x", 0.3, 0.5, 0, 0.5, 0.5},
		{"aging adds weight", 2.0, 1.0, 10 * time.Minute, 0.6, 0.6},
		{"aging partial", 2.0, 1.0, 5 * time.Minute, 0.35, 0.35},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := computeWeight(tt.ratio, tt.multiplier, tt.queueWait, 0)
			if w < tt.minWant-0.001 || w > tt.maxWant+0.001 {
				t.Errorf("computeWeight(%v, %v, %v) = %v, want [%v, %v]",
					tt.ratio, tt.multiplier, tt.queueWait, w, tt.minWant, tt.maxWant)
			}
		})
	}
}

// TestComputeWeightReservation pins the v2.5 E1 reserved minimum share: an
// additive floor term on top of the fair-share decay, so an over-budget
// owner with a reservation is not crowded out below owners without one.
func TestComputeWeightReservation(t *testing.T) {
	tests := []struct {
		name      string
		ratio     float64
		mult      float64
		queueWait time.Duration
		reserved  float64
		want      float64
	}{
		{"no reservation unchanged", 2.0, 1.0, 0, 0, 0.1},
		{"reservation lifts the floor", 2.0, 1.0, 0, 0.5, 0.6},
		{"reservation on top of multiplier", 0.3, 0.5, 0, 0.2, 0.7},
		{"reservation with aging", 2.0, 1.0, 10 * time.Minute, 0.5, 0.6 + 0.5},
		{"reservation saturates at full share", 0.0, 1.0, 0, 1.0, 2.0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := computeWeight(tt.ratio, tt.mult, tt.queueWait, tt.reserved)
			if math.Abs(w-tt.want) > 0.001 {
				t.Errorf("computeWeight(%v, %v, %v, %v) = %v, want %v",
					tt.ratio, tt.mult, tt.queueWait, tt.reserved, w, tt.want)
			}
		})
	}
}

func TestComputeWeightMonotonic(t *testing.T) {
	// Weight should decrease as ratio increases (ignoring aging).
	prev := computeWeight(0.0, 1.0, 0, 0)
	for ratio := 0.1; ratio <= 3.0; ratio += 0.1 {
		w := computeWeight(ratio, 1.0, 0, 0)
		if w > prev+0.001 {
			t.Errorf("weight increased at ratio %.1f: %.4f > %.4f", ratio, w, prev)
		}
		prev = w
	}
}

func TestComputeWeightFloor(t *testing.T) {
	// Weight should never go below 0.1 (before aging).
	w := computeWeight(100.0, 1.0, 0, 0)
	if w < 0.099 {
		t.Errorf("weight below floor: %v", w)
	}
}

func TestPeriodStart(t *testing.T) {
	now := time.Date(2026, 10, 14, 15, 30, 0, 0, time.UTC)

	daily := periodStart("daily", now)
	if daily.Hour() != 0 || daily.Day() != 14 {
		t.Errorf("daily start = %v", daily)
	}

	monthly := periodStart("monthly", now)
	if monthly.Day() != 1 || monthly.Month() != 10 {
		t.Errorf("monthly start = %v", monthly)
	}
}

func TestPriorityQueue(t *testing.T) {
	pq := &priorityQueue{}
	now := time.Now()

	// Push requests with different weights.
	items := []*queuedRequest{
		{weight: 0.5, enqueued: now},
		{weight: 1.0, enqueued: now.Add(time.Second)},
		{weight: 0.8, enqueued: now.Add(2 * time.Second)},
		{weight: 1.0, enqueued: now.Add(3 * time.Second)}, // same weight, later
	}
	for _, item := range items {
		heap.Push(pq, item)
	}

	// Pop order: highest weight first, FIFO within equal weight.
	wantWeights := []float64{1.0, 1.0, 0.8, 0.5}
	for i, want := range wantWeights {
		item := heap.Pop(pq).(*queuedRequest)
		if item.weight != want {
			t.Errorf("pop %d: weight = %v, want %v", i, item.weight, want)
		}
	}
}

func TestAgingBonus(t *testing.T) {
	tests := []struct {
		wait time.Duration
		want float64
	}{
		{0, 0},
		{5 * time.Minute, 0.25},
		{10 * time.Minute, 0.5},
		{20 * time.Minute, 0.5}, // saturates
		{-time.Minute, 0},       // negative wait clamps to 0
	}
	for _, tt := range tests {
		if got := agingBonus(tt.wait); math.Abs(got-tt.want) > 0.001 {
			t.Errorf("agingBonus(%v) = %v, want %v", tt.wait, got, tt.want)
		}
	}
}

func TestEffectiveWeight(t *testing.T) {
	now := time.Now()
	req := &queuedRequest{weight: 0.3, enqueued: now.Add(-5 * time.Minute)}
	if got := effectiveWeight(req, now); math.Abs(got-0.55) > 0.001 {
		t.Errorf("effectiveWeight = %v, want 0.55", got)
	}
}

func TestPriorityQueueAgingCatchUp(t *testing.T) {
	// A low-weight request that has waited 10 minutes gains +0.5 and must
	// overtake a fresher request with a higher static weight — the aging
	// term is what prevents starvation of deprioritized owners.
	pq := &priorityQueue{}
	now := time.Now()
	aged := &queuedRequest{weight: 0.1, enqueued: now.Add(-10 * time.Minute)} // effective 0.6
	fresh := &queuedRequest{weight: 0.5, enqueued: now}                       // effective 0.5
	heap.Push(pq, aged)
	heap.Push(pq, fresh)

	if got := heap.Pop(pq).(*queuedRequest); got != aged {
		t.Errorf("first pop = static weight %v, want the aged request (static 0.1, effective 0.6)", got.weight)
	}
}

func TestUpdatePositionsRankBased(t *testing.T) {
	d := &upstreamDispatcher{}
	now := time.Now()
	low := &queuedRequest{weight: 0.5, enqueued: now}
	high := &queuedRequest{weight: 1.0, enqueued: now.Add(time.Second)}
	mid := &queuedRequest{weight: 0.8, enqueued: now.Add(2 * time.Second)}
	for _, req := range []*queuedRequest{low, high, mid} {
		heap.Push(&d.queue, req)
	}
	d.updatePositions()

	if high.queuePos != 1 || mid.queuePos != 2 || low.queuePos != 3 {
		t.Errorf("positions = high:%d mid:%d low:%d, want 1/2/3 (rank by effective weight)",
			high.queuePos, mid.queuePos, low.queuePos)
	}
}

// newTestDispatcher returns a dispatcher with its run loop active.
func newTestDispatcher(maxConcurrent int) *upstreamDispatcher {
	d := &upstreamDispatcher{maxConcurrent: maxConcurrent}
	d.cond = sync.NewCond(&d.mu)
	go d.run()
	return d
}

// TestDispatcherCancelEvictsQueuedRequest proves the ghost-request fix: a
// cancelled queued request is evicted immediately and its deliver callback
// never runs, even after a concurrency slot frees up.
func TestDispatcherCancelEvictsQueuedRequest(t *testing.T) {
	d := newTestDispatcher(1)

	// Occupy the single slot.
	blockerRelease := make(chan struct{})
	blockerIn := make(chan struct{}, 1)
	req1, err := d.enqueue(context.Background(), 1.0, "team", 1, "team:1", func(_ *queuedRequest) {
		blockerIn <- struct{}{}
		<-blockerRelease
	})
	if err != nil {
		t.Fatalf("enqueue blocker: %v", err)
	}
	select {
	case <-blockerIn:
	case <-time.After(2 * time.Second):
		t.Fatal("blocker was not dispatched")
	}

	// Second request queues behind it.
	delivered2 := make(chan struct{}, 1)
	req2, err := d.enqueue(context.Background(), 1.0, "team", 1, "team:1", func(_ *queuedRequest) {
		delivered2 <- struct{}{}
	})
	if err != nil {
		t.Fatalf("enqueue second: %v", err)
	}
	if got := d.queueDepth(); got != 1 {
		t.Fatalf("queue depth = %d, want 1", got)
	}

	// Cancel the queued request: evicted, channels closed.
	d.cancel(req2)
	if got := d.queueDepth(); got != 0 {
		t.Errorf("queue depth after cancel = %d, want 0 (evicted)", got)
	}
	select {
	case <-req2.done:
	case <-time.After(2 * time.Second):
		t.Error("cancelled request's done channel not closed")
	}

	// Free the slot; the cancelled request must never be delivered.
	close(blockerRelease)
	select {
	case <-req1.done:
	case <-time.After(2 * time.Second):
		t.Fatal("blocker done not closed after release")
	}
	select {
	case <-delivered2:
		t.Error("cancelled request was delivered (ghost request)")
	case <-time.After(300 * time.Millisecond):
	}

	// Cancel is idempotent.
	d.cancel(req2)
}

// TestEnqueueContextCancelEvicts proves the enqueue safety net: cancelling
// the caller's context while queued evicts the request without an explicit
// cancel call from the handler.
func TestEnqueueContextCancelEvicts(t *testing.T) {
	d := newTestDispatcher(1)

	blockerRelease := make(chan struct{})
	blockerIn := make(chan struct{}, 1)
	if _, err := d.enqueue(context.Background(), 1.0, "team", 1, "team:1", func(_ *queuedRequest) {
		blockerIn <- struct{}{}
		<-blockerRelease
	}); err != nil {
		t.Fatalf("enqueue blocker: %v", err)
	}
	select {
	case <-blockerIn:
	case <-time.After(2 * time.Second):
		t.Fatal("blocker was not dispatched")
	}

	ctx, cancelCtx := context.WithCancel(context.Background())
	delivered := make(chan struct{}, 1)
	req, err := d.enqueue(ctx, 1.0, "team", 1, "team:1", func(_ *queuedRequest) {
		delivered <- struct{}{}
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	if got := d.queueDepth(); got != 1 {
		t.Fatalf("queue depth = %d, want 1", got)
	}

	cancelCtx()
	deadline := time.Now().Add(2 * time.Second)
	for d.queueDepth() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := d.queueDepth(); got != 0 {
		t.Fatalf("queue depth after ctx cancel = %d, want 0 (evicted)", got)
	}
	select {
	case <-req.done:
	case <-time.After(2 * time.Second):
		t.Error("done not closed after ctx cancel")
	}

	close(blockerRelease)
	select {
	case <-delivered:
		t.Error("request delivered after its context was cancelled (ghost request)")
	case <-time.After(300 * time.Millisecond):
	}
}

// TestDispatcherDispatchSignalsBeforeDeliveryCompletes pins the two-phase
// channel semantics the queue-wait timeout relies on: dispatched closes when
// the request leaves the queue, done closes only when delivery finishes — so
// a slow upstream exchange never trips the queue-wait timeout.
func TestDispatcherDispatchSignalsBeforeDeliveryCompletes(t *testing.T) {
	d := newTestDispatcher(0) // unlimited concurrency

	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	req, err := d.enqueue(context.Background(), 1.0, "team", 1, "team:1", func(_ *queuedRequest) {
		entered <- struct{}{}
		<-release
	})
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("delivery never started")
	}

	// Delivery is running: dispatched must be closed, done must not be.
	select {
	case <-req.dispatched:
	case <-time.After(2 * time.Second):
		t.Fatal("dispatched not closed while request in flight")
	}
	select {
	case <-req.done:
		t.Fatal("done closed while delivery still running")
	default:
	}

	close(release)
	select {
	case <-req.done:
	case <-time.After(2 * time.Second):
		t.Fatal("done not closed after delivery completed")
	}
}

// TestDispatcherScopeInFlightCounting proves the v2.5 B2 concurrency-cap
// counter: dispatched requests are counted per scope, queued requests are
// not counted until dispatched, evicting a queued request touches nothing,
// and the count is released when delivery finishes.
func TestDispatcherScopeInFlightCounting(t *testing.T) {
	d := newTestDispatcher(2) // two concurrency slots

	release := make(chan struct{})
	entered := make(chan struct{}, 4)
	deliver := func(_ *queuedRequest) {
		entered <- struct{}{}
		<-release
	}

	// Two requests in scope "key:1" (fill both slots), one in "team:2"
	// (queues), one unscoped (queues).
	reqA1, err := d.enqueue(context.Background(), 1.0, "team", 1, "key:1", deliver)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	reqA2, err := d.enqueue(context.Background(), 1.0, "team", 1, "key:1", deliver)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	reqB, err := d.enqueue(context.Background(), 1.0, "team", 2, "team:2", deliver)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}
	reqU, err := d.enqueue(context.Background(), 1.0, "user", 9, "", deliver)
	if err != nil {
		t.Fatalf("enqueue: %v", err)
	}

	// Both slots fill with the two "key:1" requests (FIFO within equal weight).
	for i := 0; i < 2; i++ {
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("request not dispatched")
		}
	}
	if got := d.inFlightForScope("key:1"); got != 2 {
		t.Errorf("inFlightForScope(key:1) = %d, want 2", got)
	}
	if got := d.inFlightForScope("team:2"); got != 0 {
		t.Errorf("inFlightForScope(team:2) = %d, want 0 (still queued, not counted)", got)
	}
	if got := d.inFlightCount(); got != 2 {
		t.Errorf("inFlightCount = %d, want 2", got)
	}

	// Evicting a queued request must not touch the counters (never counted).
	d.cancel(reqB)
	if got := d.inFlightForScope("team:2"); got != 0 {
		t.Errorf("inFlightForScope(team:2) after cancel = %d, want 0", got)
	}

	// Release the deliveries: the scope count drops back to zero.
	close(release)
	for _, req := range []*queuedRequest{reqA1, reqA2, reqU} {
		select {
		case <-req.done:
		case <-time.After(2 * time.Second):
			t.Fatal("done not closed after release")
		}
	}
	if got := d.inFlightForScope("key:1"); got != 0 {
		t.Errorf("inFlightForScope(key:1) after release = %d, want 0", got)
	}
	if got := d.inFlightCount(); got != 0 {
		t.Errorf("inFlightCount after release = %d, want 0", got)
	}
}

func TestOwnerSnapshot(t *testing.T) {
	d := &upstreamDispatcher{}
	now := time.Now()
	a1 := &queuedRequest{weight: 1.0, ownerType: "team", ownerID: 1, enqueued: now.Add(-30 * time.Second)}
	a2 := &queuedRequest{weight: 0.9, ownerType: "team", ownerID: 1, enqueued: now.Add(-10 * time.Second)}
	b1 := &queuedRequest{weight: 0.8, ownerType: "user", ownerID: 7, enqueued: now.Add(-60 * time.Second)}
	for _, req := range []*queuedRequest{a1, a2, b1} {
		heap.Push(&d.queue, req)
	}
	d.updatePositions()

	snap := d.ownerSnapshot()
	if len(snap) != 2 {
		t.Fatalf("ownerSnapshot len = %d, want 2", len(snap))
	}
	// Sorted by longest wait first: user 7 (60s) before team 1 (30s).
	if snap[0].OwnerType != "user" || snap[0].OwnerID != 7 {
		t.Errorf("snap[0] = %s %d, want user 7 (longest wait first)", snap[0].OwnerType, snap[0].OwnerID)
	}
	if snap[0].Queued != 1 || snap[0].MinPosition != 3 || snap[0].MaxWaitSecs < 59 {
		t.Errorf("snap[0] = %+v, want queued=1 min_position=3 max_wait~60", snap[0])
	}
	if snap[1].OwnerType != "team" || snap[1].OwnerID != 1 {
		t.Errorf("snap[1] = %s %d, want team 1", snap[1].OwnerType, snap[1].OwnerID)
	}
	if snap[1].Queued != 2 || snap[1].MinPosition != 1 {
		t.Errorf("snap[1] = %+v, want queued=2 min_position=1", snap[1])
	}
}
