package server

import (
	"fmt"
	"sync"
	"time"
)

// rateLimitWindow is the sliding-window length for RPM/TPM limits.
const rateLimitWindow = time.Minute

// tpmEntry is a token charge inside the sliding TPM window. Entries may be
// negative: the exact-charge adjustment after a response corrects the
// admission-time estimate, and the correction decays out with the window.
type tpmEntry struct {
	at     time.Time
	tokens int64
}

// rateLimiter enforces sliding-window RPM/TPM limits per scope. A scope is
// either a virtual key ("key:<id>") or a team ("team:<id>") — a team-scoped
// limit is shared by all the team's keys. State is in-memory, like the QoS
// dispatchers: rate limits are an admission control, not the billing record
// (billing is usage_events).
type rateLimiter struct {
	mu  sync.Mutex
	rpm map[string][]time.Time
	tpm map[string][]tpmEntry
}

func newRateLimiter() *rateLimiter {
	return &rateLimiter{
		rpm: make(map[string][]time.Time),
		tpm: make(map[string][]tpmEntry),
	}
}

// rateLimitRejection describes a rate-limit rejection with the standard
// rate-limit response headers (same shape as hardCapRejection).
type rateLimitRejection struct {
	Kind          string // "rpm" | "tpm"
	Limit         int64  // the limit that was exceeded
	Remaining     int64  // requests/tokens left in the window
	ResetUnix     int64  // unix time when the oldest window entry expires
	RetryAfterSec int    // seconds until ResetUnix (min 1)
}

// resolveScopedLimit applies key-first/team-fallback resolution to one limit
// dimension (v2.5 B1 rate limits, B2 concurrency caps): the key's value wins;
// otherwise the team's value is the fallback and the bucket is shared by all
// the team's keys. The returned scope is the bucket the limit counts against.
// teamID is 0 for personal (user) keys. A limit of 0 (or NULL on both levels)
// means "no limit" for the dimension.
func resolveScopedLimit(keyID, teamID int64, keyVal, teamVal *int64) (scope string, limit int64) {
	scope = fmt.Sprintf("key:%d", keyID)
	if keyVal != nil {
		limit = *keyVal
	}
	if limit <= 0 && teamID != 0 && teamVal != nil {
		limit = *teamVal
		scope = fmt.Sprintf("team:%d", teamID)
	}
	return scope, limit
}

// resolveRateLimits computes the effective limits for a key: each dimension
// (RPM, TPM) falls back from the key's own setting to the team's, and the
// bucket scope is the level the limit came from.
func resolveRateLimits(keyID, teamID int64, keyRPM, keyTPM, teamRPM, teamTPM *int64) (rpmScope string, rpmLimit int64, tpmScope string, tpmLimit int64) {
	rpmScope, rpmLimit = resolveScopedLimit(keyID, teamID, keyRPM, teamRPM)
	tpmScope, tpmLimit = resolveScopedLimit(keyID, teamID, keyTPM, teamTPM)
	return rpmScope, rpmLimit, tpmScope, tpmLimit
}

// admit checks the sliding windows for both dimensions and, only if both
// pass, records one request and promptEstimate tokens. Returns nil when
// admitted (or when no limits apply). TPM is the primary limiter (tokens =
// GPU work); RPM is the anti-flood guard.
func (l *rateLimiter) admit(rpmScope string, rpmLimit int64, tpmScope string, tpmLimit int64, promptEstimate int64, now time.Time) *rateLimitRejection {
	l.mu.Lock()
	defer l.mu.Unlock()

	var rpmHits []time.Time
	if rpmLimit > 0 {
		rpmHits = pruneTimes(l.rpm[rpmScope], now)
		if int64(len(rpmHits)) >= rpmLimit {
			return &rateLimitRejection{
				Kind:          "rpm",
				Limit:         rpmLimit,
				Remaining:     0,
				ResetUnix:     rpmResetUnix(rpmHits, now),
				RetryAfterSec: retryAfter(rpmResetUnix(rpmHits, now), now),
			}
		}
	}

	var tpmEntries []tpmEntry
	var used int64
	if tpmLimit > 0 {
		tpmEntries = pruneEntries(l.tpm[tpmScope], now)
		for _, e := range tpmEntries {
			used += e.tokens
		}
		if used+promptEstimate > tpmLimit {
			remaining := tpmLimit - used
			if remaining < 0 {
				remaining = 0
			}
			return &rateLimitRejection{
				Kind:          "tpm",
				Limit:         tpmLimit,
				Remaining:     remaining,
				ResetUnix:     tpmResetUnix(tpmEntries, now),
				RetryAfterSec: retryAfter(tpmResetUnix(tpmEntries, now), now),
			}
		}
	}

	// Admitted: record both dimensions.
	if rpmLimit > 0 {
		l.rpm[rpmScope] = append(rpmHits, now)
	}
	if tpmLimit > 0 {
		l.tpm[tpmScope] = append(tpmEntries, tpmEntry{at: now, tokens: promptEstimate})
	}
	return nil
}

// adjustTokens corrects the TPM window after a response completes: the
// admission-time estimate is replaced by the exact usage (delta may be
// negative; the correction decays out with the window).
func (l *rateLimiter) adjustTokens(tpmScope string, delta int64, now time.Time) {
	if tpmScope == "" || delta == 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.tpm[tpmScope] = append(pruneEntries(l.tpm[tpmScope], now), tpmEntry{at: now, tokens: delta})
}

// pruneTimes drops hits older than the window.
func pruneTimes(hits []time.Time, now time.Time) []time.Time {
	cutoff := now.Add(-rateLimitWindow)
	i := 0
	for i < len(hits) && hits[i].Before(cutoff) {
		i++
	}
	return hits[i:]
}

// pruneEntries drops entries older than the window.
func pruneEntries(entries []tpmEntry, now time.Time) []tpmEntry {
	cutoff := now.Add(-rateLimitWindow)
	i := 0
	for i < len(entries) && entries[i].at.Before(cutoff) {
		i++
	}
	return entries[i:]
}

// rpmResetUnix is when the oldest RPM hit expires (the window frees a slot).
func rpmResetUnix(hits []time.Time, now time.Time) int64 {
	if len(hits) == 0 {
		return now.Add(rateLimitWindow).Unix()
	}
	return hits[0].Add(rateLimitWindow).Unix()
}

// tpmResetUnix is when the oldest TPM entry expires — a lower bound on when
// enough capacity frees up.
func tpmResetUnix(entries []tpmEntry, now time.Time) int64 {
	if len(entries) == 0 {
		return now.Add(rateLimitWindow).Unix()
	}
	return entries[0].at.Add(rateLimitWindow).Unix()
}

// retryAfter converts a reset time to a Retry-After value (min 1 second).
func retryAfter(resetUnix int64, now time.Time) int {
	secs := int(resetUnix - now.Unix())
	if secs < 1 {
		secs = 1
	}
	return secs
}
