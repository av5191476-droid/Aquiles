package control

import (
	"fmt"
	"sync"
	"time"
)

// Campaign groups related tasks under one engagement objective — e.g. "assess
// the DMZ" — and tracks them together. Orchestration is where an operator
// expresses intent once and lets the manager fan it out into tasks.
type Campaign struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	TaskIDs   []string  `json:"task_ids"`
	CreatedAt time.Time `json:"created_at"`
}

// Orchestrator turns a list of authorized seed targets into a campaign of
// tasks, each started through the Manager (and therefore each scope-checked).
type Orchestrator struct {
	mgr *Manager

	mu        sync.Mutex
	campaigns map[string]*Campaign
	seq       int
}

// NewOrchestrator builds an orchestrator over a manager.
func NewOrchestrator(m *Manager) *Orchestrator {
	return &Orchestrator{mgr: m, campaigns: make(map[string]*Campaign)}
}

// LaunchRequest describes a campaign to launch.
type LaunchRequest struct {
	Name      string   `json:"name"`
	Objective string   `json:"objective"`
	Targets   []string `json:"targets"`
}

// Launch starts one task per target. Targets that fail the scope check are
// reported back and skipped rather than aborting the whole campaign.
func (o *Orchestrator) Launch(req LaunchRequest) (*Campaign, []error) {
	o.mu.Lock()
	o.seq++
	id := fmt.Sprintf("camp-%d", o.seq)
	o.mu.Unlock()

	camp := &Campaign{ID: id, Name: req.Name, CreatedAt: time.Now()}
	var errs []error
	for _, t := range req.Targets {
		taskID, err := o.mgr.Start(StartRequest{Objective: req.Objective, Target: t})
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", t, err))
			continue
		}
		camp.TaskIDs = append(camp.TaskIDs, taskID)
	}

	o.mu.Lock()
	o.campaigns[id] = camp
	o.mu.Unlock()
	return camp, errs
}

// Campaign returns a campaign by id.
func (o *Orchestrator) Campaign(id string) (*Campaign, bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	c, ok := o.campaigns[id]
	return c, ok
}

// Progress summarizes how a campaign's tasks are doing.
type Progress struct {
	Total     int            `json:"total"`
	ByState   map[string]int `json:"by_state"`
	Completed bool           `json:"completed"`
}

// Progress computes live progress for a campaign.
func (o *Orchestrator) Progress(id string) (Progress, bool) {
	o.mu.Lock()
	c, ok := o.campaigns[id]
	o.mu.Unlock()
	if !ok {
		return Progress{}, false
	}
	p := Progress{Total: len(c.TaskIDs), ByState: map[string]int{}}
	done := 0
	for _, tid := range c.TaskIDs {
		rec, ok := o.mgr.Task(tid)
		if !ok {
			continue
		}
		p.ByState[string(rec.State)]++
		switch rec.State {
		case "completed", "failed", "cancelled":
			done++
		}
	}
	p.Completed = done == len(c.TaskIDs) && len(c.TaskIDs) > 0
	return p, true
}
