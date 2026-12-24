package engine

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Sandbox runs external tooling inside a locked-down Docker container. Aquiles
// never executes third-party scanners on the host directly: they run with no
// extra privileges, a memory/CPU cap, a read-only root filesystem and an
// explicit network mode, so a misbehaving tool cannot damage the operator's
// machine or escape the engagement scope.
type Sandbox struct {
	// Enabled gates real execution. When false, Plan returns the command that
	// would run without executing it (dry run) — the safe default.
	Enabled bool
	// Image is the container image that bundles the tooling.
	Image string
	// Network is the docker network mode ("none", or a scoped bridge the
	// operator has pre-created). Defaults to "none".
	Network string
	// MemoryMB and CPUs cap container resources.
	MemoryMB int
	CPUs     string
	// Timeout bounds a single tool run.
	Timeout time.Duration
}

// NewSandbox returns a conservative, disabled-by-default sandbox.
func NewSandbox(image string) *Sandbox {
	return &Sandbox{
		Enabled:  false,
		Image:    image,
		Network:  "none",
		MemoryMB: 512,
		CPUs:     "1.0",
		Timeout:  2 * time.Minute,
	}
}

// RunResult captures a sandboxed command's outcome.
type RunResult struct {
	Command  []string
	Stdout   string
	Stderr   string
	ExitCode int
	DryRun   bool
	Duration time.Duration
}

// args builds the hardened `docker run` invocation for a tool command.
func (s *Sandbox) args(cmd []string) []string {
	net := s.Network
	if net == "" {
		net = "none"
	}
	base := []string{
		"run", "--rm",
		"--network", net,
		"--memory", fmt.Sprintf("%dm", s.MemoryMB),
		"--cpus", s.CPUs,
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges",
		"--pids-limit", "256",
		s.Image,
	}
	return append(base, cmd...)
}

// Run executes cmd inside the sandbox, or returns a dry-run description when
// the sandbox is disabled.
func (s *Sandbox) Run(ctx context.Context, cmd []string) (RunResult, error) {
	full := append([]string{"docker"}, s.args(cmd)...)
	if !s.Enabled {
		return RunResult{Command: full, DryRun: true}, nil
	}
	if s.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, s.Timeout)
		defer cancel()
	}
	start := time.Now()
	c := exec.CommandContext(ctx, full[0], full[1:]...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	res := RunResult{
		Command:  full,
		Stdout:   out.String(),
		Stderr:   errb.String(),
		Duration: time.Since(start),
	}
	if ee, ok := err.(*exec.ExitError); ok {
		res.ExitCode = ee.ExitCode()
		return res, nil
	}
	return res, err
}

// Describe returns the hardened command line as a string, for logging/preview.
func (s *Sandbox) Describe(cmd []string) string {
	return "docker " + strings.Join(s.args(cmd), " ")
}
