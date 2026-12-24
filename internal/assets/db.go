// Package assets holds everything Aquiles learns during an engagement:
// the targets it discovers (asset graph), the work it has done (task records),
// what it has already covered (coverage frontier), and how it reached each
// place (exploration graph). db.go is the shared store the rest use.
package assets

import (
	"sync"
	"time"
)

// Severity follows the common qualitative scale used in security reporting.
type Severity string

const (
	SevInfo     Severity = "info"
	SevLow      Severity = "low"
	SevMedium   Severity = "medium"
	SevHigh     Severity = "high"
	SevCritical Severity = "critical"
)

// Finding is a single security observation produced by a tool.
type Finding struct {
	ID        string            `json:"id"`
	TaskID    string            `json:"task_id"`
	AssetID   string            `json:"asset_id"`
	Title     string            `json:"title"`
	Severity  Severity          `json:"severity"`
	Tool      string            `json:"tool"`
	Evidence  string            `json:"evidence"`
	Metadata  map[string]string `json:"metadata,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// SecurityDatabase is the in-memory store backing the asset graph, task
// records and findings. It is concurrency-safe. A production deployment would
// swap the maps for a persistent backend behind the same methods.
type SecurityDatabase struct {
	mu       sync.RWMutex
	assets   *AssetGraph
	records  *TaskRecords
	findings map[string]*Finding
	coverage *CoverageFrontier
	explore  *ExplorationGraph
}

// NewSecurityDatabase wires the sub-stores together.
func NewSecurityDatabase() *SecurityDatabase {
	db := &SecurityDatabase{
		findings: make(map[string]*Finding),
	}
	db.assets = newAssetGraph()
	db.records = newTaskRecords()
	db.coverage = newCoverageFrontier(db.assets)
	db.explore = newExplorationGraph()
	return db
}

// Assets returns the asset graph store.
func (db *SecurityDatabase) Assets() *AssetGraph { return db.assets }

// Records returns the task records store.
func (db *SecurityDatabase) Records() *TaskRecords { return db.records }

// Coverage returns the coverage frontier.
func (db *SecurityDatabase) Coverage() *CoverageFrontier { return db.coverage }

// Exploration returns the exploration graph.
func (db *SecurityDatabase) Exploration() *ExplorationGraph { return db.explore }

// AddFinding stores a finding and attaches it to its asset.
func (db *SecurityDatabase) AddFinding(f *Finding) {
	if f.CreatedAt.IsZero() {
		f.CreatedAt = time.Now()
	}
	db.mu.Lock()
	db.findings[f.ID] = f
	db.mu.Unlock()
	db.assets.attachFinding(f.AssetID, f.ID)
}

// Findings returns a snapshot of all findings, optionally filtered by minimum
// severity.
func (db *SecurityDatabase) Findings(min Severity) []*Finding {
	db.mu.RLock()
	defer db.mu.RUnlock()
	out := make([]*Finding, 0, len(db.findings))
	for _, f := range db.findings {
		if sevRank(f.Severity) >= sevRank(min) {
			out = append(out, f)
		}
	}
	return out
}

// Stats summarizes the current state of the database for the API/console.
type Stats struct {
	Assets          int                `json:"assets"`
	Tasks           int                `json:"tasks"`
	Findings        int                `json:"findings"`
	FindingsBySev   map[Severity]int   `json:"findings_by_severity"`
	FrontierPending int                `json:"frontier_pending"`
}

// Stats collects counters across the sub-stores.
func (db *SecurityDatabase) Stats() Stats {
	db.mu.RLock()
	bySev := map[Severity]int{}
	for _, f := range db.findings {
		bySev[f.Severity]++
	}
	total := len(db.findings)
	db.mu.RUnlock()
	return Stats{
		Assets:          db.assets.Count(),
		Tasks:           db.records.Count(),
		Findings:        total,
		FindingsBySev:   bySev,
		FrontierPending: db.coverage.PendingCount(),
	}
}

func sevRank(s Severity) int {
	switch s {
	case SevCritical:
		return 4
	case SevHigh:
		return 3
	case SevMedium:
		return 2
	case SevLow:
		return 1
	default:
		return 0
	}
}
