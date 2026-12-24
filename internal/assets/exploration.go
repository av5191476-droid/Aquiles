package assets

import (
	"sync"
	"time"
)

// ExplorationNode records a point the engine reached and the action that took
// it there. Together the nodes form a tree the operator can replay to
// understand how a deep finding was arrived at.
type ExplorationNode struct {
	ID       string    `json:"id"`
	ParentID string    `json:"parent_id,omitempty"`
	TaskID   string    `json:"task_id"`
	Action   string    `json:"action"` // e.g. "port-scan", "http-probe"
	AssetID  string    `json:"asset_id,omitempty"`
	Outcome  string    `json:"outcome"`
	At       time.Time `json:"at"`
}

// ExplorationGraph stores the exploration tree.
type ExplorationGraph struct {
	mu    sync.RWMutex
	nodes map[string]*ExplorationNode
	order []string
}

func newExplorationGraph() *ExplorationGraph {
	return &ExplorationGraph{nodes: make(map[string]*ExplorationNode)}
}

// Record appends a node and returns its id.
func (e *ExplorationGraph) Record(n *ExplorationNode) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if n.ID == "" {
		n.ID = genID("exp", len(e.nodes)+1)
	}
	if n.At.IsZero() {
		n.At = time.Now()
	}
	e.nodes[n.ID] = n
	e.order = append(e.order, n.ID)
	return n.ID
}

// Path walks from a node back to the root, returning nodes root-first.
func (e *ExplorationGraph) Path(id string) []*ExplorationNode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var rev []*ExplorationNode
	for cur := id; cur != ""; {
		n, ok := e.nodes[cur]
		if !ok {
			break
		}
		rev = append(rev, n)
		cur = n.ParentID
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev
}

// List returns all nodes in insertion order.
func (e *ExplorationGraph) List() []*ExplorationNode {
	e.mu.RLock()
	defer e.mu.RUnlock()
	out := make([]*ExplorationNode, 0, len(e.order))
	for _, id := range e.order {
		out = append(out, e.nodes[id])
	}
	return out
}

func genID(prefix string, n int) string {
	return prefix + "-" + itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
