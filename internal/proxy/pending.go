package proxy

import (
	"sync"
	"time"
)

// Pending tracks requests forwarded to the server so that responses coming
// back can be matched. A response whose id was never requested (or was
// already answered) is unsolicited and is dropped: a compromised or buggy
// server cannot inject responses to calls the agent never made.
type Pending struct {
	mu  sync.Mutex
	m   map[string]pendingEntry
	ttl time.Duration
	max int
	now func() time.Time
}

type pendingEntry struct {
	isList bool
	at     time.Time
}

// NewPending returns a table whose entries expire after ttl and which holds
// at most max entries (oldest evicted first).
func NewPending(ttl time.Duration, max int) *Pending {
	return &Pending{m: map[string]pendingEntry{}, ttl: ttl, max: max, now: time.Now}
}

func pkey(agent, session, id string) string { return agent + "\x00" + session + "\x00" + id }

// Add records a forwarded request.
func (p *Pending) Add(agent, session, id string, isList bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if len(p.m) >= p.max {
		for k, e := range p.m { // drop expired first, then arbitrary oldest
			if now.Sub(e.at) > p.ttl {
				delete(p.m, k)
			}
		}
		if len(p.m) >= p.max {
			var oldestK string
			var oldest time.Time
			for k, e := range p.m {
				if oldestK == "" || e.at.Before(oldest) {
					oldestK, oldest = k, e.at
				}
			}
			delete(p.m, oldestK)
		}
	}
	p.m[pkey(agent, session, id)] = pendingEntry{isList: isList, at: now}
}

// Take removes and returns a pending request (ok=false if unknown or expired).
func (p *Pending) Take(agent, session, id string) (isList, ok bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	k := pkey(agent, session, id)
	e, found := p.m[k]
	if !found {
		return false, false
	}
	delete(p.m, k)
	if p.now().Sub(e.at) > p.ttl {
		return false, false
	}
	return e.isList, true
}

// Len reports the number of tracked requests.
func (p *Pending) Len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.m)
}
