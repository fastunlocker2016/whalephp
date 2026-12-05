package ownerapi

import (
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fastunlocker2016/whalephp/internal/clock"
)

const (
	defaultMaxTrackedIPs = 10000
	staleBucketTTL       = 15 * time.Minute
)

type ipBucket struct {
	tokens   float64
	lastTime time.Time
}

// RateLimiter implements a bounded-memory per-IP token bucket limiter.
type RateLimiter struct {
	mu         sync.Mutex
	buckets    map[string]*ipBucket
	ratePerSec float64
	burst      float64
	maxBuckets int
	clk        clock.Clock
	trustProxy bool
}

// NewRateLimiter creates a per-IP token bucket allowing ratePerMinute requests
// per minute with a burst equal to burst (defaults to ratePerMinute if <= 0).
func NewRateLimiter(ratePerMinute, burst int, clk clock.Clock, trustProxy bool) *RateLimiter {
	if ratePerMinute <= 0 {
		ratePerMinute = 120
	}
	if burst <= 0 {
		burst = ratePerMinute
	}
	if clk == nil {
		clk = clock.SystemClock{}
	}
	return &RateLimiter{
		buckets:    make(map[string]*ipBucket),
		ratePerSec: float64(ratePerMinute) / 60.0,
		burst:      float64(burst),
		maxBuckets: defaultMaxTrackedIPs,
		clk:        clk,
		trustProxy: trustProxy,
	}
}

// Allow checks whether key has an available token and returns the retry delay if denied.
func (rl *RateLimiter) Allow(key string) (allowed bool, retryAfter time.Duration) {
	now := rl.clk.Now().UTC()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.buckets) >= rl.maxBuckets {
		rl.evictStaleLocked(now)
	}

	b, exists := rl.buckets[key]
	if !exists {
		if len(rl.buckets) >= rl.maxBuckets {
			// Bounded memory protection: evict oldest single bucket when full.
			rl.evictOldestLocked()
		}
		rl.buckets[key] = &ipBucket{
			tokens:   rl.burst - 1,
			lastTime: now,
		}
		return true, 0
	}

	elapsed := now.Sub(b.lastTime).Seconds()
	if elapsed > 0 {
		b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.ratePerSec)
		b.lastTime = now
	}
	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	needed := 1.0 - b.tokens
	waitSec := needed / rl.ratePerSec
	return false, time.Duration(math.Ceil(waitSec)) * time.Second
}

func (rl *RateLimiter) evictStaleLocked(now time.Time) {
	for ip, b := range rl.buckets {
		if now.Sub(b.lastTime) > staleBucketTTL {
			delete(rl.buckets, ip)
		}
	}
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for ip, b := range rl.buckets {
		if first || b.lastTime.Before(oldestTime) {
			oldestKey = ip
			oldestTime = b.lastTime
			first = false
		}
	}
	if oldestKey != "" {
		delete(rl.buckets, oldestKey)
	}
}

// ClientIP extracts the client IP from r.RemoteAddr (or X-Forwarded-For only
// when TrustProxyHeaders is explicitly configured).
func (rl *RateLimiter) ClientIP(r *http.Request) string {
	if rl.trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first, _, _ := strings.Cut(xff, ",")
			if ip := net.ParseIP(strings.TrimSpace(first)); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if raw := strings.TrimSpace(r.RemoteAddr); raw != "" {
		return raw
	}
	return "unknown"
}
