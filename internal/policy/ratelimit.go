package policy

import (
	"fmt"
	"sync"
	"time"
)

// Limiter enforces each agent's fixed-window rate limit. The clock is
// injectable for tests.
type Limiter struct {
	mu     sync.Mutex
	now    func() time.Time
	counts map[string]*limitWindow
}

type limitWindow struct {
	start time.Time
	n     int
}

// NewLimiter returns a limiter using now (time.Now if nil).
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, counts: map[string]*limitWindow{}}
}

// Allow records a call against the agent's own rate limit and returns a deny
// Decision if the limit is exceeded.
func (l *Limiter) Allow(p *Policy, agent, tool string) *Decision {
	a := p.Agent(agent)
	if a == nil || a.RateLimit == nil {
		return nil
	}
	rl := a.RateLimit
	key := "agent\x00" + agent
	if rl.PerTool {
		key += "\x00" + tool
	}
	if ok, _ := l.AllowKey(key, rl.Calls, time.Duration(rl.WindowSeconds)*time.Second); !ok {
		d := Decision{Outcome: Deny, Rule: "rate_limit",
			Reason: fmt.Sprintf("rate limit %d calls / %ds exceeded for %q", rl.Calls, rl.WindowSeconds, agent)}
		return &d
	}
	return nil
}

// AllowKey records one hit for key in a fixed window and reports whether it
// is within calls per window. When refused it returns how long until the
// window resets (for a Retry-After header).
func (l *Limiter) AllowKey(key string, calls int, window time.Duration) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if len(l.counts) > 10000 { // bound memory: drop expired windows
		for k, w := range l.counts {
			if now.Sub(w.start) >= window {
				delete(l.counts, k)
			}
		}
	}
	w := l.counts[key]
	if w == nil || now.Sub(w.start) >= window {
		w = &limitWindow{start: now}
		l.counts[key] = w
	}
	w.n++
	if w.n > calls {
		return false, w.start.Add(window).Sub(now)
	}
	return true, 0
}
