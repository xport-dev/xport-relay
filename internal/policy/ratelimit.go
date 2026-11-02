package policy

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
)

// rateLimitAction builds a token bucket per bucket key (CEL
// expressions, e.g. conn.ClientIP). capacity tokens refill at
// capacity/period; excess requests get 429 with Retry-After. The
// limiter lives as long as the session — sessions are ephemeral, and
// buckets per client IP stay naturally bounded.
func rateLimitAction(config map[string]any) (func(*execContext) *verdict, error) {
	capacity := num(config, "capacity", 0)
	if capacity <= 0 {
		return nil, fmt.Errorf("config.capacity must be positive")
	}
	period, err := time.ParseDuration(str(config, "rate"))
	if err != nil || period <= 0 {
		return nil, fmt.Errorf("config.rate must be a duration like 30s or 1m")
	}

	env, err := newEnv(phaseRequest)
	if err != nil {
		return nil, err
	}
	keys := strSlice(config, "bucket_key")
	if len(keys) == 0 {
		keys = []string{"conn.ClientIP"}
	}
	if len(keys) > MaxExpressions {
		return nil, fmt.Errorf("at most %d bucket_key expressions", MaxExpressions)
	}
	var progs []cel.Program
	for _, k := range keys {
		ast, iss := env.Compile(k)
		if iss.Err() != nil {
			return nil, fmt.Errorf("bucket_key %q: %w", k, iss.Err())
		}
		prg, err := env.Program(ast)
		if err != nil {
			return nil, err
		}
		progs = append(progs, prg)
	}

	rl := &tokenBucketLimiter{
		capacity:   capacity,
		refillPerS: capacity / period.Seconds(),
		progs:      progs,
		buckets:    map[string]*bucket{},
	}
	return func(ctx *execContext) *verdict {
		if !rl.allow(rl.key(ctx)) {
			return &verdict{
				stop:    true,
				status:  http.StatusTooManyRequests,
				headers: map[string]string{"Retry-After": "1"},
				body:    "rate limit exceeded",
			}
		}
		return nil
	}, nil
}

type tokenBucketLimiter struct {
	capacity   float64
	refillPerS float64
	progs      []cel.Program

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// key evaluates the bucket_key expressions against the request.
func (rl *tokenBucketLimiter) key(ctx *execContext) string {
	parts := make([]string, 0, len(rl.progs))
	for _, prg := range rl.progs {
		out, _, err := prg.Eval(ctx.vars)
		if err != nil {
			parts = append(parts, "?")
			continue
		}
		parts = append(parts, fmt.Sprintf("%v", out.Value()))
	}
	return strings.Join(parts, "|")
}

func (rl *tokenBucketLimiter) allow(key string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()
	b, ok := rl.buckets[key]
	if !ok {
		b = &bucket{tokens: rl.capacity, last: time.Now()}
		rl.buckets[key] = b
	}
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * rl.refillPerS
	if b.tokens > rl.capacity {
		b.tokens = rl.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// ClientIP resolves the original client IP. Safe only behind the
// trusted edge chain (Cloudflare → nginx → relay), which overwrites
// these headers; a directly exposed relay must not trust them.
func ClientIP(r *http.Request) string {
	if ip := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); ip != "" {
		return ip
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}
