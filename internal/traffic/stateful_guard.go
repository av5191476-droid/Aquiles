package traffic

import (
	"fmt"
	"sync"
	"time"
)

// StatefulGuard rate-limits and sequences requests that change target state,
// so autonomous workers cannot hammer a system or run destructive actions out
// of order. It complements the scope guard (which decides *whether* a target
// may be touched) by governing *how fast* and *how often*.
type StatefulGuard struct {
	mu          sync.Mutex
	perTarget   map[string]*bucket
	ratePerMin  int
	maxInFlight int
	inFlight    map[string]int
}

type bucket struct {
	tokens   float64
	last     time.Time
	capacity float64
	refill   float64 // tokens per second
}

// NewStatefulGuard builds a guard allowing ratePerMin requests per target per
// minute and at most maxInFlight concurrent stateful requests per target.
func NewStatefulGuard(ratePerMin, maxInFlight int) *StatefulGuard {
	if ratePerMin <= 0 {
		ratePerMin = 60
	}
	if maxInFlight <= 0 {
		maxInFlight = 4
	}
	return &StatefulGuard{
		perTarget:   make(map[string]*bucket),
		inFlight:    make(map[string]int),
		ratePerMin:  ratePerMin,
		maxInFlight: maxInFlight,
	}
}

// Acquire asks permission to send one stateful request to target. On success
// it returns a release func that MUST be called when the request completes.
func (g *StatefulGuard) Acquire(target string) (release func(), err error) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.inFlight[target] >= g.maxInFlight {
		return nil, fmt.Errorf("stateful guard: too many concurrent requests to %s", target)
	}

	b := g.perTarget[target]
	if b == nil {
		b = &bucket{
			tokens:   float64(g.ratePerMin),
			capacity: float64(g.ratePerMin),
			refill:   float64(g.ratePerMin) / 60.0,
			last:     time.Now(),
		}
		g.perTarget[target] = b
	}
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.refill
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.last = now
	if b.tokens < 1 {
		return nil, fmt.Errorf("stateful guard: rate limit reached for %s", target)
	}
	b.tokens--
	g.inFlight[target]++

	released := false
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if released {
			return
		}
		released = true
		if g.inFlight[target] > 0 {
			g.inFlight[target]--
		}
	}, nil
}
