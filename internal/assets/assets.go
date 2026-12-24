package assets

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// AssetKind classifies a node in the asset graph.
type AssetKind string

const (
	KindHost    AssetKind = "host"
	KindService AssetKind = "service"
	KindURL     AssetKind = "url"
	KindCred    AssetKind = "credential"
)

// Asset is a discovered entity: a host, an open service, a URL, etc.
// Assets form a graph via Parent, letting the engine reason about how a
// target was reached and what sits behind it.
type Asset struct {
	ID         string            `json:"id"`
	Kind       AssetKind         `json:"kind"`
	Value      string            `json:"value"` // e.g. "10.0.0.5", "10.0.0.5:443", "https://.../login"
	Host       string            `json:"host"`
	Port       int               `json:"port,omitempty"`
	ParentID   string            `json:"parent_id,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
	FindingIDs []string          `json:"finding_ids,omitempty"`
	FirstSeen  time.Time         `json:"first_seen"`
}

// AssetGraph stores assets keyed by a stable identity so the same service is
// never recorded twice.
type AssetGraph struct {
	mu       sync.RWMutex
	byID     map[string]*Asset
	byIdent  map[string]string // identity -> id
	children map[string][]string
}

func newAssetGraph() *AssetGraph {
	return &AssetGraph{
		byID:     make(map[string]*Asset),
		byIdent:  make(map[string]string),
		children: make(map[string][]string),
	}
}

func identity(kind AssetKind, value string) string {
	return fmt.Sprintf("%s|%s", kind, value)
}

// Upsert inserts the asset if new (returning created=true) or returns the
// existing one. Identity is (kind, value), so repeated discovery is idempotent.
func (g *AssetGraph) Upsert(a *Asset) (stored *Asset, created bool) {
	ident := identity(a.Kind, a.Value)
	g.mu.Lock()
	defer g.mu.Unlock()
	if id, ok := g.byIdent[ident]; ok {
		return g.byID[id], false
	}
	if a.ID == "" {
		a.ID = fmt.Sprintf("ast-%d", len(g.byID)+1)
	}
	if a.FirstSeen.IsZero() {
		a.FirstSeen = time.Now()
	}
	g.byID[a.ID] = a
	g.byIdent[ident] = a.ID
	if a.ParentID != "" {
		g.children[a.ParentID] = append(g.children[a.ParentID], a.ID)
	}
	return a, true
}

// Get returns an asset by id.
func (g *AssetGraph) Get(id string) (*Asset, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	a, ok := g.byID[id]
	return a, ok
}

// Children returns the ids of assets discovered through the given asset.
func (g *AssetGraph) Children(id string) []string {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := append([]string(nil), g.children[id]...)
	return out
}

// Count returns the number of assets known.
func (g *AssetGraph) Count() int {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return len(g.byID)
}

// List returns all assets sorted by first-seen time (stable for display).
func (g *AssetGraph) List() []*Asset {
	g.mu.RLock()
	defer g.mu.RUnlock()
	out := make([]*Asset, 0, len(g.byID))
	for _, a := range g.byID {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FirstSeen.Before(out[j].FirstSeen) })
	return out
}

func (g *AssetGraph) attachFinding(assetID, findingID string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if a, ok := g.byID[assetID]; ok {
		a.FindingIDs = append(a.FindingIDs, findingID)
	}
}
