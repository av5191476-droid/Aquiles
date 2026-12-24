package engine

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

func newTestEngine(t *testing.T, g *scope.Guard) (*Engine, *assets.SecurityDatabase) {
	t.Helper()
	db := assets.NewSecurityDatabase()
	reg := NewRegistry()
	RegisterBuiltins(reg)
	return NewEngine(Deps{
		Registry:  reg,
		Provider:  NewHeuristicProvider(),
		DB:        db,
		Scope:     g,
		Stateful:  traffic.NewStatefulGuard(600, 8),
		Intercept: traffic.NewInterceptRules(),
		Recorder:  traffic.NewRecorder(),
		Sandbox:   NewSandbox("test"),
		MaxSteps:  20,
	}), db
}

// TestEngineRunsAgainstAuthorizedLocalTarget spins up a local HTTP server, puts
// it in scope, and verifies the engine probes it and records assets.
func TestEngineRunsAgainstAuthorizedLocalTarget(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "aquiles-test/1.0")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer ts.Close()

	host, port := hostAndPort(t, ts.URL)

	g := scope.NewGuard()
	if err := g.Load(&scope.Engagement{
		ID: "t1", Authorization: "unit-test",
		Rules: []scope.Rule{{Pattern: host, Allow: true}},
	}); err != nil {
		t.Fatalf("load scope: %v", err)
	}

	eng, db := newTestEngine(t, g)
	db.Records().Create(&assets.TaskRecord{ID: "task-1", Objective: "recon", Target: host + ":" + port})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := eng.Run(ctx, TaskSpec{ID: "task-1", Objective: "recon", Target: host + ":" + port}); err != nil {
		t.Fatalf("engine run: %v", err)
	}

	rec, _ := db.Records().Snapshot("task-1")
	if rec.State != assets.StateCompleted {
		t.Fatalf("expected completed, got %s (err=%s)", rec.State, rec.Error)
	}
	if db.Assets().Count() == 0 {
		t.Fatal("expected at least one discovered asset")
	}
	if len(rec.Steps) == 0 {
		t.Fatal("expected an audit trail of steps")
	}
}

// TestEngineRefusesOutOfScope verifies the engine does not probe a target that
// scope does not authorize: no assets should be recorded for it.
func TestEngineRefusesOutOfScope(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(200)
	}))
	defer ts.Close()
	host, port := hostAndPort(t, ts.URL)

	g := scope.NewGuard()
	// Authorize a DIFFERENT host, so the test target is out of scope.
	if err := g.Load(&scope.Engagement{
		ID: "t2", Authorization: "unit-test",
		Rules: []scope.Rule{{Pattern: "10.255.255.1", Allow: true}},
	}); err != nil {
		t.Fatalf("load scope: %v", err)
	}

	eng, db := newTestEngine(t, g)
	db.Records().Create(&assets.TaskRecord{ID: "task-2", Target: host + ":" + port})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = eng.Run(ctx, TaskSpec{ID: "task-2", Objective: "recon", Target: host + ":" + port})

	for _, a := range db.Assets().List() {
		if strings.HasPrefix(a.Value, host) {
			t.Fatalf("engine reached out-of-scope target: %s", a.Value)
		}
	}
}

func hostAndPort(t *testing.T, url string) (string, string) {
	t.Helper()
	u := strings.TrimPrefix(url, "http://")
	host, port, err := net.SplitHostPort(u)
	if err != nil {
		t.Fatalf("split %q: %v", u, err)
	}
	return host, port
}

var _ = time.Second
