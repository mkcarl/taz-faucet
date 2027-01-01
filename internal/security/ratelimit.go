package security

import (
	"math"
	"sync"
	"time"
)

const (
	defaultIdleTTL        = 10 * time.Minute
	maxCleanupInterval    = 1 * time.Minute
	defaultMaxBucketCount = 100_000
)

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
	lastSeen   time.Time
}

// Limiter is a thread-safe per-key token bucket rate limiter with bounded memory via
// lazy eviction of idle buckets.
type Limiter struct {
	mu              sync.Mutex
	rate            float64
	burst           int
	idleTTL         time.Duration
	cleanupInterval time.Duration
	maxBuckets      int
	lastCleanup     time.Time
	nowFn           func() time.Time
	buckets         map[string]*tokenBucket
}

// NewLimiter creates a token bucket Limiter allowing ratePerSecond refills up to burst tokens.
// Buckets idle longer than idleTTL are lazily evicted.
func NewLimiter(ratePerSecond float64, burst int, idleTTL time.Duration) *Limiter {
	return newLimiterWithClock(ratePerSecond, burst, idleTTL, defaultMaxBucketCount, time.Now)
}

func newLimiterWithClock(ratePerSecond float64, burst int, idleTTL time.Duration, maxBuckets int, nowFn func() time.Time) *Limiter {
	if ratePerSecond <= 0 {
		ratePerSecond = 1
	}
	if burst < 1 {
		burst = 1
	}
	if idleTTL <= 0 {
		idleTTL = defaultIdleTTL
	}
	if maxBuckets <= 0 {
		maxBuckets = defaultMaxBucketCount
	}
	if nowFn == nil {
		nowFn = time.Now
	}

	cleanupInterval := idleTTL
	if cleanupInterval > maxCleanupInterval {
		cleanupInterval = maxCleanupInterval
	}

	return &Limiter{
		rate:            ratePerSecond,
		burst:           burst,
		idleTTL:         idleTTL,
		cleanupInterval: cleanupInterval,
		maxBuckets:      maxBuckets,
		lastCleanup:     nowFn(),
		nowFn:           nowFn,
		buckets:         make(map[string]*tokenBucket),
	}
}

// Allow checks whether key may consume one token, returning (allowed, retryAfterSeconds).
func (l *Limiter) Allow(key string) (bool, int64) {
	if l == nil {
		return true, 0
	}

	now := l.nowFn()

	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastCleanup) >= l.cleanupInterval || len(l.buckets) >= l.maxBuckets {
		l.evictStaleLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxBuckets {
			l.evictOldestLocked()
		}
		l.buckets[key] = &tokenBucket{
			tokens:     float64(l.burst - 1),
			lastRefill: now,
			lastSeen:   now,
		}
		return true, 0
	}

	if elapsed := now.Sub(b.lastRefill).Seconds(); elapsed > 0 {
		b.tokens = math.Min(float64(l.burst), b.tokens+elapsed*l.rate)
		b.lastRefill = now
	}
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	needed := 1.0 - b.tokens
	retryAfter := int64(math.Ceil(needed / l.rate))
	if retryAfter < 1 {
		retryAfter = 1
	}
	return false, retryAfter
}

// EvictStale removes all buckets idle for at least idleTTL and returns the number removed.
func (l *Limiter) EvictStale() int {
	if l == nil {
		return 0
	}
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.evictStaleLocked(now)
}

// Len returns the number of active buckets currently tracked.
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) evictStaleLocked(now time.Time) int {
	removed := 0
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) >= l.idleTTL {
			delete(l.buckets, k)
			removed++
		}
	}
	l.lastCleanup = now
	return removed
}

func (l *Limiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, b := range l.buckets {
		if first || b.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = b.lastSeen
			first = false
		}
	}
	if !first {
		delete(l.buckets, oldestKey)
	}
}
