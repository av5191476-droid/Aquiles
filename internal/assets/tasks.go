package assets

import (
	"sort"
	"sync"
	"time"
)

// TaskState is the lifecycle of a unit of testing work.
type TaskState string

const (
	StatePending   TaskState = "pending"
	StatePlanning  TaskState = "planning"
	StateRunning   TaskState = "running"
	StateCompleted TaskState = "completed"
	StateFailed    TaskState = "failed"
	StateCancelled TaskState = "cancelled"
)

// TaskRecord is the persisted view of a task: what it asked for, where it is,
// and a running log. The engine updates these as work progresses so a
// returning operator can see exactly what happened.
type TaskRecord struct {
	ID         string    `json:"id"`
	Objective  string    `json:"objective"`
	Target     string    `json:"target"`
	State      TaskState `json:"state"`
	Steps      []Step    `json:"steps"`
	FindingIDs []string  `json:"finding_ids,omitempty"`
	Error      string    `json:"error,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Step is one entry in a task's audit log.
type Step struct {
	At      time.Time `json:"at"`
	Tool    string    `json:"tool"`
	Summary string    `json:"summary"`
}

// TaskRecords stores task records concurrency-safely.
type TaskRecords struct {
	mu    sync.RWMutex
	byID  map[string]*TaskRecord
	order []string
}

func newTaskRecords() *TaskRecords {
	return &TaskRecords{byID: make(map[string]*TaskRecord)}
}

// Create stores a new record.
func (t *TaskRecords) Create(rec *TaskRecord) {
	now := time.Now()
	rec.CreatedAt, rec.UpdatedAt = now, now
	if rec.State == "" {
		rec.State = StatePending
	}
	t.mu.Lock()
	t.byID[rec.ID] = rec
	t.order = append(t.order, rec.ID)
	t.mu.Unlock()
}

// Get returns a record by id.
func (t *TaskRecords) Get(id string) (*TaskRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	r, ok := t.byID[id]
	return r, ok
}

// SetState transitions a task and stamps the update time.
func (t *TaskRecords) SetState(id string, s TaskState) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.byID[id]; ok {
		r.State = s
		r.UpdatedAt = time.Now()
	}
}

// Fail records a terminal error on a task.
func (t *TaskRecords) Fail(id, msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.byID[id]; ok {
		r.State = StateFailed
		r.Error = msg
		r.UpdatedAt = time.Now()
	}
}

// AppendStep adds an audit entry.
func (t *TaskRecords) AppendStep(id string, step Step) {
	if step.At.IsZero() {
		step.At = time.Now()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.byID[id]; ok {
		r.Steps = append(r.Steps, step)
		r.UpdatedAt = step.At
	}
}

// LinkFinding attaches a finding id to the task.
func (t *TaskRecords) LinkFinding(id, findingID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if r, ok := t.byID[id]; ok {
		r.FindingIDs = append(r.FindingIDs, findingID)
		r.UpdatedAt = time.Now()
	}
}

// Count returns the number of task records.
func (t *TaskRecords) Count() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.byID)
}

// List returns records in creation order.
func (t *TaskRecords) List() []*TaskRecord {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*TaskRecord, 0, len(t.order))
	for _, id := range t.order {
		out = append(out, t.byID[id])
	}
	return out
}

// Snapshot returns a shallow copy safe to serialize outside the lock.
func (t *TaskRecords) Snapshot(id string) (TaskRecord, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	r, ok := t.byID[id]
	if !ok {
		return TaskRecord{}, false
	}
	cp := *r
	cp.Steps = append([]Step(nil), r.Steps...)
	sort.SliceStable(cp.Steps, func(i, j int) bool { return cp.Steps[i].At.Before(cp.Steps[j].At) })
	return cp, true
}
