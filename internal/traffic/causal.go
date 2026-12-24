package traffic

import (
	"sync"
	"time"
)

// CausalLink connects an action to an effect observed shortly after it, so the
// engine can argue "request X caused behavior Y" when writing up a finding.
// This is evidence bookkeeping, not exploitation.
type CausalLink struct {
	CauseID  string        `json:"cause_id"`
	EffectID string        `json:"effect_id"`
	Target   string        `json:"target"`
	Gap      time.Duration `json:"gap"`
	Note     string        `json:"note"`
}

// CausalAnalyzer keeps a short per-target window of recent exchanges and links
// a notable effect (an error, a status change) to the action that preceded it.
type CausalAnalyzer struct {
	mu     sync.Mutex
	window map[string]*Exchange // last exchange per target
	links  []CausalLink
}

func newCausalAnalyzer() *CausalAnalyzer {
	return &CausalAnalyzer{window: make(map[string]*Exchange)}
}

func (c *CausalAnalyzer) observe(ex *Exchange) {
	c.mu.Lock()
	defer c.mu.Unlock()
	prev := c.window[ex.Target]
	c.window[ex.Target] = ex

	if prev == nil {
		return
	}
	// A transition into an error state right after a prior request is the
	// kind of causal pair worth preserving for the report.
	if ex.Status >= 500 && prev.Status < 500 {
		c.links = append(c.links, CausalLink{
			CauseID:  prev.ID,
			EffectID: ex.ID,
			Target:   ex.Target,
			Gap:      ex.At.Sub(prev.At),
			Note:     "error state followed a prior request",
		})
	}
}

// Links returns a snapshot of inferred causal links.
func (c *CausalAnalyzer) Links() []CausalLink {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]CausalLink(nil), c.links...)
}
