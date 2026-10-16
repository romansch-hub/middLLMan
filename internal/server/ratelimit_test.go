package server

import (
	"testing"
	"time"
)

func int64ptr(v int64) *int64 { return &v }

func TestResolveRateLimits(t *testing.T) {
	tests := []struct {
		name             string
		keyID, teamID    int64
		keyRPM, keyTPM   *int64
		teamRPM, teamTPM *int64
		wantRPMScope     string
		wantRPM          int64
		wantTPMScope     string
		wantTPM          int64
	}{
		{
			name:  "key limits win",
			keyID: 7, teamID: 3,
			keyRPM: int64ptr(10), keyTPM: int64ptr(1000),
			teamRPM: int64ptr(50), teamTPM: int64ptr(5000),
			wantRPMScope: "key:7", wantRPM: 10,
			wantTPMScope: "key:7", wantTPM: 1000,
		},
		{
			name:  "team fallback per dimension",
			keyID: 7, teamID: 3,
			keyTPM:  int64ptr(1000),
			teamRPM: int64ptr(50), teamTPM: int64ptr(5000),
			wantRPMScope: "team:3", wantRPM: 50,
			wantTPMScope: "key:7", wantTPM: 1000,
		},
		{
			name:  "no limits",
			keyID: 7, teamID: 3,
			wantRPMScope: "key:7", wantRPM: 0,
			wantTPMScope: "key:7", wantTPM: 0,
		},
		{
			name:  "personal key has no team fallback",
			keyID: 9, teamID: 0,
			keyRPM: nil, keyTPM: nil,
			teamRPM: int64ptr(50), teamTPM: int64ptr(5000),
			wantRPMScope: "key:9", wantRPM: 0,
			wantTPMScope: "key:9", wantTPM: 0,
		},
		{
			name:  "team limit shared bucket scope",
			keyID: 7, teamID: 3,
			teamRPM:      int64ptr(50),
			wantRPMScope: "team:3", wantRPM: 50,
			wantTPMScope: "key:7", wantTPM: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rpmScope, rpmLimit, tpmScope, tpmLimit := resolveRateLimits(
				tt.keyID, tt.teamID, tt.keyRPM, tt.keyTPM, tt.teamRPM, tt.teamTPM)
			if rpmScope != tt.wantRPMScope || rpmLimit != tt.wantRPM ||
				tpmScope != tt.wantTPMScope || tpmLimit != tt.wantTPM {
				t.Errorf("resolveRateLimits = (%s %d, %s %d), want (%s %d, %s %d)",
					rpmScope, rpmLimit, tpmScope, tpmLimit,
					tt.wantRPMScope, tt.wantRPM, tt.wantTPMScope, tt.wantTPM)
			}
		})
	}
}

func TestResolveScopedLimit(t *testing.T) {
	tests := []struct {
		name          string
		keyID, teamID int64
		keyVal        *int64
		teamVal       *int64
		wantScope     string
		wantLimit     int64
	}{
		{"key wins", 7, 3, int64ptr(2), int64ptr(5), "key:7", 2},
		{"team fallback", 7, 3, nil, int64ptr(5), "team:3", 5},
		{"explicit zero falls back", 7, 3, int64ptr(0), int64ptr(5), "team:3", 5},
		{"no limit anywhere", 7, 3, nil, nil, "key:7", 0},
		{"personal key ignores team", 9, 0, nil, int64ptr(5), "key:9", 0},
		{"team zero is still the scope", 7, 3, nil, int64ptr(0), "team:3", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope, limit := resolveScopedLimit(tt.keyID, tt.teamID, tt.keyVal, tt.teamVal)
			if scope != tt.wantScope || limit != tt.wantLimit {
				t.Errorf("resolveScopedLimit = (%s %d), want (%s %d)", scope, limit, tt.wantScope, tt.wantLimit)
			}
		})
	}
}

func TestRateLimiterRPM(t *testing.T) {
	l := newRateLimiter()
	now := time.Now()

	// rpmLimit=2: two admissions pass, the third is rejected.
	for i := 0; i < 2; i++ {
		if rej := l.admit("key:1", 2, "", 0, 0, now); rej != nil {
			t.Fatalf("admit %d rejected: %+v", i, rej)
		}
	}
	rej := l.admit("key:1", 2, "", 0, 0, now)
	if rej == nil {
		t.Fatal("third admit should be rejected")
	}
	if rej.Kind != "rpm" || rej.Limit != 2 || rej.Remaining != 0 {
		t.Errorf("rejection = %+v, want kind=rpm limit=2 remaining=0", rej)
	}
	if rej.ResetUnix <= now.Unix() {
		t.Errorf("ResetUnix = %d, want > now (%d)", rej.ResetUnix, now.Unix())
	}
	if rej.RetryAfterSec < 1 || rej.RetryAfterSec > 60 {
		t.Errorf("RetryAfterSec = %d, want in [1, 60]", rej.RetryAfterSec)
	}

	// A different scope is unaffected.
	if rej := l.admit("key:2", 2, "", 0, 0, now); rej != nil {
		t.Errorf("other key rejected: %+v", rej)
	}

	// After the window slides past the oldest hit, admission works again.
	later := now.Add(rateLimitWindow + time.Second)
	if rej := l.admit("key:1", 2, "", 0, 0, later); rej != nil {
		t.Errorf("admit after window expiry rejected: %+v", rej)
	}
}

func TestRateLimiterTPM(t *testing.T) {
	l := newRateLimiter()
	now := time.Now()

	// tpmLimit=100: an admission reserves the prompt estimate (30).
	if rej := l.admit("", 0, "key:1", 100, 30, now); rej != nil {
		t.Fatalf("first admit rejected: %+v", rej)
	}
	// used=30; another estimate of 30 → 60 ≤ 100, admitted.
	if rej := l.admit("", 0, "key:1", 100, 30, now); rej != nil {
		t.Fatalf("second admit rejected: %+v", rej)
	}
	// used=60; estimate 50 → 110 > 100, rejected with remaining = 40.
	rej := l.admit("", 0, "key:1", 100, 50, now)
	if rej == nil {
		t.Fatal("third admit should be rejected")
	}
	if rej.Kind != "tpm" || rej.Limit != 100 || rej.Remaining != 40 {
		t.Errorf("rejection = %+v, want kind=tpm limit=100 remaining=40", rej)
	}

	// The exact-charge adjustment adds to the window: one of the two
	// admitted responses completed with exact usage 45 (estimate was 30),
	// so the window holds 30 + 30 + 15 = 75.
	l.adjustTokens("key:1", 15, now)
	// used=75; estimate 30 → 105 > 100, rejected (remaining 25). Without
	// the adjustment the window would be 60 and this would pass.
	rej = l.admit("", 0, "key:1", 100, 30, now)
	if rej == nil || rej.Remaining != 25 {
		t.Errorf("admit after adjustment = %+v, want tpm rejection with remaining=25 (window 75)", rej)
	}

	// Negative adjustments self-correct: the other response completed with
	// exact usage 15 (estimate was 30), so the window drops back to 60.
	l.adjustTokens("key:1", -15, now)
	if rej := l.admit("", 0, "key:1", 100, 30, now); rej != nil {
		t.Errorf("admit after negative adjustment rejected: %+v (window should be 60)", rej)
	}

	// Window expiry frees the bucket.
	later := now.Add(rateLimitWindow + time.Second)
	if rej := l.admit("", 0, "key:1", 100, 100, later); rej != nil {
		t.Errorf("admit after window expiry rejected: %+v", rej)
	}
}

func TestRateLimiterRejectedRequestConsumesNothing(t *testing.T) {
	l := newRateLimiter()
	now := time.Now()

	// RPM limit 1, TPM limit 10. First request: estimate 20 > 10 → TPM
	// rejects; the RPM hit must NOT be recorded.
	if rej := l.admit("key:1", 1, "key:1", 10, 20, now); rej == nil || rej.Kind != "tpm" {
		t.Fatalf("first admit = %+v, want tpm rejection", rej)
	}
	// Second request within both limits must pass — proof the rejected
	// request consumed no RPM slot.
	if rej := l.admit("key:1", 1, "key:1", 10, 5, now); rej != nil {
		t.Errorf("second admit rejected: %+v (rejected request must not consume RPM)", rej)
	}
}

func TestRateLimiterNoLimits(t *testing.T) {
	l := newRateLimiter()
	now := time.Now()
	for i := 0; i < 100; i++ {
		if rej := l.admit("key:1", 0, "key:1", 0, 1000000, now); rej != nil {
			t.Fatalf("admit %d with no limits rejected: %+v", i, rej)
		}
	}
}
