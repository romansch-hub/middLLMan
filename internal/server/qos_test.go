package server

import (
	"container/heap"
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
			w := computeWeight(tt.ratio, tt.multiplier, tt.queueWait)
			if w < tt.minWant-0.001 || w > tt.maxWant+0.001 {
				t.Errorf("computeWeight(%v, %v, %v) = %v, want [%v, %v]",
					tt.ratio, tt.multiplier, tt.queueWait, w, tt.minWant, tt.maxWant)
			}
		})
	}
}

func TestComputeWeightMonotonic(t *testing.T) {
	// Weight should decrease as ratio increases (ignoring aging).
	prev := computeWeight(0.0, 1.0, 0)
	for ratio := 0.1; ratio <= 3.0; ratio += 0.1 {
		w := computeWeight(ratio, 1.0, 0)
		if w > prev+0.001 {
			t.Errorf("weight increased at ratio %.1f: %.4f > %.4f", ratio, w, prev)
		}
		prev = w
	}
}

func TestComputeWeightFloor(t *testing.T) {
	// Weight should never go below 0.1 (before aging).
	w := computeWeight(100.0, 1.0, 0)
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
