package engine

import (
	"context"
	"fmt"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

// Worker executes a single planned Action: it looks up the tool, runs it with
// a guarded context, and writes everything the tool produced into the stores.
// Workers are stateless and safe to run in parallel.
type Worker struct {
	registry  *Registry
	db        *assets.SecurityDatabase
	scope     *scope.Guard
	stateful  *traffic.StatefulGuard
	intercept *traffic.InterceptRules
	recorder  *traffic.Recorder
}

// NewWorker builds a worker bound to the shared guards and stores.
func NewWorker(deps Deps) *Worker {
	return &Worker{
		registry:  deps.Registry,
		db:        deps.DB,
		scope:     deps.Scope,
		stateful:  deps.Stateful,
		intercept: deps.Intercept,
		recorder:  deps.Recorder,
	}
}

// Execute runs one action and returns the tool result. It records an
// exploration node and task step regardless of success so the audit trail is
// complete.
func (w *Worker) Execute(ctx context.Context, taskID, parentExp string, a Action) (ToolResult, string, error) {
	tool, ok := w.registry.Get(a.Tool)
	if !ok {
		return ToolResult{}, parentExp, fmt.Errorf("unknown tool %q", a.Tool)
	}

	tc := ToolContext{
		TaskID:    taskID,
		Target:    a.Target,
		Params:    a.Params,
		Scope:     w.scope,
		Stateful:  w.stateful,
		Intercept: w.intercept,
		Recorder:  w.recorder,
		DB:        w.db,
	}

	res, err := tool.Run(ctx, tc)

	outcome := "ok"
	if err != nil {
		outcome = "error: " + err.Error()
	} else if res.Summary != "" {
		outcome = res.Summary
	}

	expID := w.db.Exploration().Record(&assets.ExplorationNode{
		ParentID: parentExp, TaskID: taskID, Action: a.Tool, Outcome: outcome,
	})

	w.db.Records().AppendStep(taskID, assets.Step{Tool: a.Tool, Summary: outcome})

	if err != nil {
		return res, expID, err
	}

	// Persist tool output: assets already upserted by the tool; here we store
	// findings, link them to the task, and push frontier items.
	for _, f := range res.Findings {
		if f.ID == "" {
			f.ID = fmt.Sprintf("find-%s-%d", taskID, len(f.Title))
		}
		f.TaskID = taskID
		w.db.AddFinding(f)
		w.db.Records().LinkFinding(taskID, f.ID)
	}
	for _, item := range res.Frontier {
		w.db.Coverage().Add(item)
	}
	return res, expID, nil
}
