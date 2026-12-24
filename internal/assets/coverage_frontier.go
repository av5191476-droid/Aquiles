package assets

import (
	"sync"
)

// FrontierItem is a piece of attack surface that has been discovered but not
// yet fully tested. The planner pulls from the frontier to decide what to do
// next, so testing expands outward from what is already known rather than
// repeating work.
type FrontierItem struct {
	AssetID string `json:"asset_id"`
	Reason  string `json:"reason"`  // why this is worth exploring
	Weight  int    `json:"weight"`  // higher = more promising
	Tool    string `json:"tool"`    // suggested next tool, if any
}

// CoverageFrontier tracks which assets still have unexplored surface. It is
// the "what's left to do" view that keeps the engine from looping.
type CoverageFrontier struct {
	mu       sync.Mutex
	graph    *AssetGraph
	pending  map[string]FrontierItem
	explored map[string]bool
}

func newCoverageFrontier(g *AssetGraph) *CoverageFrontier {
	return &CoverageFrontier{
		graph:    g,
		pending:  make(map[string]FrontierItem),
		explored: make(map[string]bool),
	}
}

// Add puts an item on the frontier unless its asset has already been explored.
// If the asset is already pending, the higher-weight reason wins.
func (c *CoverageFrontier) Add(item FrontierItem) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.explored[item.AssetID] {
		return
	}
	if cur, ok := c.pending[item.AssetID]; ok && cur.Weight >= item.Weight {
		return
	}
	c.pending[item.AssetID] = item
}

// Next pops the highest-weight pending item and marks its asset explored.
// Returns ok=false when the frontier is empty.
func (c *CoverageFrontier) Next() (FrontierItem, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var best FrontierItem
	var bestKey string
	found := false
	for k, it := range c.pending {
		if !found || it.Weight > best.Weight {
			best, bestKey, found = it, k, true
		}
	}
	if !found {
		return FrontierItem{}, false
	}
	delete(c.pending, bestKey)
	c.explored[best.AssetID] = true
	return best, true
}

// PendingCount reports how much surface is still queued.
func (c *CoverageFrontier) PendingCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.pending)
}

// Explored reports whether an asset has been drawn from the frontier already.
func (c *CoverageFrontier) Explored(assetID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.explored[assetID]
}
