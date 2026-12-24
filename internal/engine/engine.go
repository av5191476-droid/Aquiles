package engine

import (
	"context"
	"fmt"
	"sync"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

// Deps bundles the shared collaborators the engine and its workers need.
type Deps struct {
	Registry  *Registry
	Provider  ModelProvider
	DB        *assets.SecurityDatabase
	Scope     *scope.Guard
	Stateful  *traffic.StatefulGuard
	Intercept *traffic.InterceptRules
	Recorder  *traffic.Recorder
	Sandbox   *Sandbox
	// MaxSteps bounds the total tool runs per task so the engine always
	// terminates.
	MaxSteps int
}

// Engine is the autonomous testing core. It drives the plan→execute loop for a
// task, expanding along the coverage frontier until the objective is met or the
// step budget is spent. All target access is gated by the scope guard.
type Engine struct {
	deps    Deps
	planner *Planner
	worker  *Worker
}

// NewEngine assembles the engine from its dependencies.
func NewEngine(deps Deps) *Engine {
	if deps.MaxSteps <= 0 {
		deps.MaxSteps = 50
	}
	return &Engine{
		deps:    deps,
		planner: NewPlanner(deps.Provider, deps.Registry, deps.DB),
		worker:  NewWorker(deps),
	}
}

// TaskSpec is the engine's input for one task.
type TaskSpec struct {
	ID        string
	Objective string
	Target    string // host or host:port the operator authorized as the seed
}

// Run executes a task to completion. It is blocking; callers that want
// background execution run it in a goroutine (the manager does).
func (e *Engine) Run(ctx context.Context, spec TaskSpec) error {
	rec := e.deps.DB.Records()
	rec.SetState(spec.ID, assets.StatePlanning)

	// Seed the exploration tree and frontier with the operator-chosen target.
	rootExp := e.deps.DB.Exploration().Record(&assets.ExplorationNode{
		TaskID: spec.ID, Action: "seed", Outcome: "target " + spec.Target,
	})

	type work struct {
		target    string
		parentExp string
		covered   map[string]bool
	}
	queue := []work{{target: spec.Target, parentExp: rootExp, covered: map[string]bool{}}}

	rec.SetState(spec.ID, assets.StateRunning)
	steps := 0

	for len(queue) > 0 {
		if steps >= e.deps.MaxSteps {
			rec.AppendStep(spec.ID, assets.Step{Tool: "engine",
				Summary: fmt.Sprintf("step budget (%d) reached", e.deps.MaxSteps)})
			break
		}
		if err := ctx.Err(); err != nil {
			rec.SetState(spec.ID, assets.StateCancelled)
			return err
		}

		cur := queue[0]
		queue = queue[1:]

		// Drive the recon ladder for this target until the planner says done.
		for {
			if steps >= e.deps.MaxSteps {
				break
			}
			pc := PlanContext{
				TaskID:    spec.ID,
				Objective: spec.Objective,
				Target:    cur.target,
				Covered:   keys(cur.covered),
				Signals:   signalStrings(e.deps.Recorder.Signals().TopFor(hostOf(cur.target))),
			}
			action, done, err := e.planner.Plan(ctx, pc)
			if err != nil {
				rec.Fail(spec.ID, err.Error())
				return err
			}
			if done {
				break
			}
			cur.covered[action.Tool] = true
			steps++
			_, expID, runErr := e.worker.Execute(ctx, spec.ID, cur.parentExp, action)
			if runErr != nil {
				// A single tool error (e.g. scope denial, host down) is logged
				// and does not abort the task.
				continue
			}
			cur.parentExp = expID
		}

		// Expand along the frontier: newly discovered services become targets.
		for {
			item, ok := e.deps.DB.Coverage().Next()
			if !ok {
				break
			}
			a, ok := e.deps.DB.Assets().Get(item.AssetID)
			if !ok {
				continue
			}
			queue = append(queue, work{
				target:    a.Value,
				parentExp: cur.parentExp,
				covered:   map[string]bool{},
			})
		}
	}

	rec.SetState(spec.ID, assets.StateCompleted)
	return nil
}

func keys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func signalStrings(sigs []traffic.Signal) []string {
	out := make([]string, 0, len(sigs))
	for _, s := range sigs {
		out = append(out, s.Kind+": "+s.Detail)
	}
	return out
}

func hostOf(target string) string {
	h, _ := splitHostPort(target, 0)
	return h
}

// parallelRunner is a small helper the manager can use to run several engine
// tasks concurrently with a bounded worker pool.
type parallelRunner struct {
	sem chan struct{}
	wg  sync.WaitGroup
}

func newParallelRunner(max int) *parallelRunner {
	if max <= 0 {
		max = 1
	}
	return &parallelRunner{sem: make(chan struct{}, max)}
}

func (p *parallelRunner) go_(fn func()) {
	p.wg.Add(1)
	p.sem <- struct{}{}
	go func() {
		defer p.wg.Done()
		defer func() { <-p.sem }()
		fn()
	}()
}

func (p *parallelRunner) wait() { p.wg.Wait() }
