// Package control is the task-control plane of Aquiles: it accepts work from
// the operator, resolves it into tasks, hands tasks to the autonomous engine,
// and tracks their lifecycle. The HTTP API and console sit on top of it.
package control

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/engine"
	"github.com/aquiles/aquiles/internal/scope"
)

// Manager owns the task lifecycle. It is the single place that creates tasks,
// starts engine runs, and exposes their state. It refuses to start any task
// whose seed target is outside the loaded engagement scope.
type Manager struct {
	engine *engine.Engine
	db     *assets.SecurityDatabase
	scope  *scope.Guard

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
	seq     int
}

// NewManager builds a task manager.
func NewManager(e *engine.Engine, db *assets.SecurityDatabase, g *scope.Guard) *Manager {
	return &Manager{
		engine:  e,
		db:      db,
		scope:   g,
		cancels: make(map[string]context.CancelFunc),
	}
}

// StartRequest is the operator's ask to begin a task.
type StartRequest struct {
	Objective string `json:"objective"`
	Target    string `json:"target"`
}

// Start validates the request against scope, creates a task record, and
// launches the engine in the background. It returns the new task id.
func (m *Manager) Start(req StartRequest) (string, error) {
	if m.scope.Engagement() == nil {
		return "", fmt.Errorf("no engagement loaded; refusing to start work")
	}
	host, port := hostPort(req.Target)
	if d := m.scope.Check(host, port); !d.Allowed {
		return "", fmt.Errorf("target %q is out of scope: %s", req.Target, d.Reason)
	}

	m.mu.Lock()
	m.seq++
	id := fmt.Sprintf("task-%d-%d", time.Now().Unix(), m.seq)
	m.mu.Unlock()

	m.db.Records().Create(&assets.TaskRecord{
		ID: id, Objective: req.Objective, Target: req.Target, State: assets.StatePending,
	})

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancels[id] = cancel
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.cancels, id)
			m.mu.Unlock()
		}()
		if err := m.engine.Run(ctx, engine.TaskSpec{
			ID: id, Objective: req.Objective, Target: req.Target,
		}); err != nil && ctx.Err() == nil {
			m.db.Records().Fail(id, err.Error())
		}
	}()

	return id, nil
}

// Cancel stops a running task if present.
func (m *Manager) Cancel(id string) bool {
	m.mu.Lock()
	cancel, ok := m.cancels[id]
	m.mu.Unlock()
	if ok {
		cancel()
		m.db.Records().SetState(id, assets.StateCancelled)
	}
	return ok
}

// Task returns a snapshot of a task record.
func (m *Manager) Task(id string) (assets.TaskRecord, bool) {
	return m.db.Records().Snapshot(id)
}

// Tasks lists all task records.
func (m *Manager) Tasks() []*assets.TaskRecord {
	return m.db.Records().List()
}

// DB exposes the underlying database for read-only reporting endpoints.
func (m *Manager) DB() *assets.SecurityDatabase { return m.db }

func hostPort(target string) (string, int) {
	for i := len(target) - 1; i >= 0; i-- {
		if target[i] == ':' {
			host := target[:i]
			port := 0
			for _, c := range target[i+1:] {
				if c < '0' || c > '9' {
					return target, 0
				}
				port = port*10 + int(c-'0')
			}
			return host, port
		}
	}
	return target, 0
}
