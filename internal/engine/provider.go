package engine

import (
	"context"
	"strings"
)

// ModelProvider abstracts the reasoning model the planner and workers consult.
// Keeping it an interface lets Aquiles run fully offline with a deterministic
// heuristic provider, or against a hosted LLM, without touching the engine.
type ModelProvider interface {
	// Name identifies the provider for logging.
	Name() string
	// Plan proposes the next tool to run given the objective and current
	// signals. It returns a tool name from the allowed set and a rationale.
	Plan(ctx context.Context, in PlanInput) (PlanOutput, error)
}

// PlanInput is the context handed to the provider for a planning decision.
type PlanInput struct {
	Objective    string
	Target       string
	AllowedTools []string
	Signals      []string // short human-readable signal descriptions
	Covered      []string // tools already run against this target
}

// PlanOutput is the provider's decision.
type PlanOutput struct {
	Tool      string
	Params    map[string]string
	Rationale string
	Done      bool // true when the provider judges the objective satisfied
}

// HeuristicProvider is a dependency-free provider. It encodes a sensible
// recon-first methodology so Aquiles is useful without any external model:
// scan, then identify services, then inspect. It is the default.
type HeuristicProvider struct{}

// NewHeuristicProvider returns the built-in offline planner.
func NewHeuristicProvider() *HeuristicProvider { return &HeuristicProvider{} }

// Name implements ModelProvider.
func (h *HeuristicProvider) Name() string { return "heuristic" }

// Plan implements a fixed recon progression, steered by signals when present.
func (h *HeuristicProvider) Plan(_ context.Context, in PlanInput) (PlanOutput, error) {
	covered := map[string]bool{}
	for _, c := range in.Covered {
		covered[c] = true
	}
	allowed := map[string]bool{}
	for _, a := range in.AllowedTools {
		allowed[a] = true
	}

	// Follow signals first: an error leak or auth boundary is worth a closer
	// HTTP look.
	for _, s := range in.Signals {
		ls := strings.ToLower(s)
		if (strings.Contains(ls, "error") || strings.Contains(ls, "auth")) &&
			allowed["http-probe"] && !covered["http-probe"] {
			return PlanOutput{Tool: "http-probe", Rationale: "signal suggests a closer HTTP look"}, nil
		}
	}

	// Default recon ladder.
	ladder := []string{"port-scan", "http-probe", "tls-inspect"}
	for _, step := range ladder {
		if allowed[step] && !covered[step] {
			return PlanOutput{Tool: step, Rationale: "recon ladder: " + step}, nil
		}
	}
	return PlanOutput{Done: true, Rationale: "recon ladder exhausted for this target"}, nil
}
