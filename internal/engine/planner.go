package engine

import (
	"context"

	"github.com/aquiles/aquiles/internal/assets"
)

// Planner turns an objective into the next concrete action. It blends the
// model provider's suggestion with hard state from the database (what has
// already been covered, what signals exist) so planning is grounded, not
// hallucinated.
type Planner struct {
	provider ModelProvider
	registry *Registry
	db       *assets.SecurityDatabase
}

// NewPlanner builds a planner.
func NewPlanner(p ModelProvider, r *Registry, db *assets.SecurityDatabase) *Planner {
	return &Planner{provider: p, registry: r, db: db}
}

// Action is a planned unit of work for a worker to execute.
type Action struct {
	Tool      string
	Target    string
	Params    map[string]string
	Rationale string
}

// PlanContext carries per-task planning state.
type PlanContext struct {
	TaskID    string
	Objective string
	Target    string
	// Covered lists tool names already run against Target in this task.
	Covered []string
	Signals []string
}

// Plan asks the provider for the next action and validates it against the
// registry. It returns done=true when no further action is warranted.
func (p *Planner) Plan(ctx context.Context, pc PlanContext) (Action, bool, error) {
	out, err := p.provider.Plan(ctx, PlanInput{
		Objective:    pc.Objective,
		Target:       pc.Target,
		AllowedTools: p.registry.Names(),
		Signals:      pc.Signals,
		Covered:      pc.Covered,
	})
	if err != nil {
		return Action{}, false, err
	}
	if out.Done {
		return Action{}, true, nil
	}
	// Validate the provider stayed within the real toolset; if it drifted,
	// fall back to done rather than running an unknown tool.
	if _, ok := p.registry.Get(out.Tool); !ok {
		return Action{}, true, nil
	}
	return Action{
		Tool:      out.Tool,
		Target:    pc.Target,
		Params:    out.Params,
		Rationale: out.Rationale,
	}, false, nil
}
