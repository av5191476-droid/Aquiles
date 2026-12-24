package engine

import (
	"context"
	"fmt"
	"sort"
	"sync"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

// ToolContext is the sandboxed capability bundle handed to every tool. A tool
// may ONLY reach the network through these guarded helpers, never directly, so
// scope, rate limiting and intercept rules always apply.
type ToolContext struct {
	TaskID    string
	Target    string
	Params    map[string]string
	Scope     *scope.Guard
	Stateful  *traffic.StatefulGuard
	Intercept *traffic.InterceptRules
	Recorder  *traffic.Recorder
	DB        *assets.SecurityDatabase
}

// ToolResult is what a tool reports back to the worker.
type ToolResult struct {
	Summary  string
	Assets   []*assets.Asset
	Findings []*assets.Finding
	Frontier []assets.FrontierItem
}

// Tool is one capability in Aquiles' toolbox. Implementations must be safe to
// run concurrently and must respect ToolContext guards.
type Tool struct {
	Name        string
	Description string
	// Stateful marks tools that change target state; these go through the
	// stateful guard's concurrency and rate controls.
	Stateful bool
	Run      func(ctx context.Context, tc ToolContext) (ToolResult, error)
}

// Registry holds the available tools. The planner reads it to choose work and
// the worker looks up tools by name to run them.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]*Tool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{tools: make(map[string]*Tool)}
}

// Register adds a tool, overwriting any prior tool with the same name.
func (r *Registry) Register(t *Tool) {
	r.mu.Lock()
	r.tools[t.Name] = t
	r.mu.Unlock()
}

// Get looks up a tool by name.
func (r *Registry) Get(name string) (*Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[name]
	return t, ok
}

// Names returns the registered tool names, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.tools))
	for n := range r.tools {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// guardedDial runs fn only if the target passes scope and, for stateful tools,
// the stateful guard. It centralizes the safety checks so individual tools
// stay simple.
func guardedDial(tc ToolContext, host string, port int, stateful bool, fn func() error) error {
	if err := tc.Scope.MustAllow(host, port); err != nil {
		return err
	}
	if stateful {
		release, err := tc.Stateful.Acquire(fmt.Sprintf("%s:%d", host, port))
		if err != nil {
			return err
		}
		defer release()
	}
	return fn()
}
