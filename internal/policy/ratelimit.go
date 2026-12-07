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
	counts map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// NewLimiter returns a limiter using now (time.Now if nil).
func NewLimiter(now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, counts: map[string]*window{}}
}

// Allow records a call and returns a deny Decision if the limit is exceeded.
func (l *Limiter) Allow(p *Policy, agent, tool string) *Decision {
	a := p.Agent(agent)
	if a == nil || a.RateLimit == nil {
		return nil
	}
	rl := a.RateLimit
	key := agent
	if rl.PerTool {
		key += "\x00" + tool
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	w := l.counts[key]
	if w == nil || now.Sub(w.start) >= time.Duration(rl.WindowSeconds)*time.Second {
		w = &window{start: now}
		l.counts[key] = w
	}
	w.n++
	if w.n > rl.Calls {
		d := Decision{Outcome: Deny, Rule: "rate_limit",
			Reason: fmt.Sprintf("rate limit %d calls / %ds exceeded for %q", rl.Calls, rl.WindowSeconds, agent)}
		return &d
	}
	return nil
}
