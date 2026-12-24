// Command aquiles starts the Aquiles control plane: it assembles the scope
// guard, security database, autonomous engine and HTTP API, then serves.
//
// Aquiles is an authorized security-testing orchestrator. It will not touch any
// target that is not listed in a loaded engagement scope. Use it only against
// systems you own or have explicit written permission to test.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/control"
	"github.com/aquiles/aquiles/internal/engine"
	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

func main() {
	addr := flag.String("addr", ":8787", "HTTP listen address")
	engagementPath := flag.String("engagement", "", "path to an engagement scope JSON to preload")
	ratePerMin := flag.Int("rate", 120, "max stateful requests per target per minute")
	maxInFlight := flag.Int("inflight", 4, "max concurrent stateful requests per target")
	maxSteps := flag.Int("max-steps", 50, "max tool runs per task")
	sandboxImage := flag.String("sandbox-image", "aquiles/tools:latest", "docker image for external tooling")
	enableSandbox := flag.Bool("enable-sandbox", false, "actually run external tools in Docker (default: dry run)")
	flag.Parse()

	logger := log.New(os.Stdout, "aquiles ", log.LstdFlags|log.Lmsgprefix)

	// --- assemble the stores and guards ---
	db := assets.NewSecurityDatabase()
	guard := scope.NewGuard()
	stateful := traffic.NewStatefulGuard(*ratePerMin, *maxInFlight)
	intercept := traffic.NewInterceptRules()
	recorder := traffic.NewRecorder()

	registry := engine.NewRegistry()
	engine.RegisterBuiltins(registry)

	sandbox := engine.NewSandbox(*sandboxImage)
	sandbox.Enabled = *enableSandbox

	eng := engine.NewEngine(engine.Deps{
		Registry:  registry,
		Provider:  engine.NewHeuristicProvider(),
		DB:        db,
		Scope:     guard,
		Stateful:  stateful,
		Intercept: intercept,
		Recorder:  recorder,
		Sandbox:   sandbox,
		MaxSteps:  *maxSteps,
	})

	mgr := control.NewManager(eng, db, guard)
	orch := control.NewOrchestrator(mgr)
	srv := control.NewServer(mgr, orch, guard)

	// --- optional engagement preload ---
	if *engagementPath != "" {
		if err := loadEngagement(guard, *engagementPath); err != nil {
			logger.Fatalf("loading engagement: %v", err)
		}
		logger.Printf("engagement loaded from %s", *engagementPath)
	} else {
		logger.Printf("no engagement preloaded — POST one to /v1/engagement before starting work")
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		logger.Printf("listening on %s", *addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Fatalf("server error: %v", err)
		}
	}()

	// --- graceful shutdown ---
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	logger.Printf("shutting down...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func loadEngagement(guard *scope.Guard, path string) error {
	f, err := os.Open(path) //nolint:gosec // operator-supplied config path
	if err != nil {
		return err
	}
	defer f.Close()
	var eng scope.Engagement
	if err := json.NewDecoder(f).Decode(&eng); err != nil {
		return err
	}
	return guard.Load(&eng)
}
