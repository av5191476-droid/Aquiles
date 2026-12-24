package control

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/aquiles/aquiles/internal/assets"
	"github.com/aquiles/aquiles/internal/scope"
)

// Server is the HTTP API in front of the control plane. It is intentionally
// small and dependency-free (net/http only). Every mutating endpoint flows
// through the Manager/Orchestrator, so scope enforcement is never bypassed.
type Server struct {
	mgr   *Manager
	orch  *Orchestrator
	scope *scope.Guard
	mux   *http.ServeMux
}

// NewServer wires routes.
func NewServer(mgr *Manager, orch *Orchestrator, g *scope.Guard) *Server {
	s := &Server{mgr: mgr, orch: orch, scope: g, mux: http.NewServeMux()}
	s.routes()
	return s
}

// Handler returns the configured mux.
func (s *Server) Handler() http.Handler { return s.logging(s.mux) }

func (s *Server) routes() {
	s.mux.HandleFunc("/healthz", s.handleHealth)
	s.mux.HandleFunc("/v1/engagement", s.handleEngagement)
	s.mux.HandleFunc("/v1/tasks", s.handleTasks)         // GET list, POST start
	s.mux.HandleFunc("/v1/tasks/", s.handleTaskByID)     // GET one, DELETE cancel
	s.mux.HandleFunc("/v1/campaigns", s.handleCampaigns) // POST launch
	s.mux.HandleFunc("/v1/findings", s.handleFindings)
	s.mux.HandleFunc("/v1/assets", s.handleAssets)
	s.mux.HandleFunc("/v1/stats", s.handleStats)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "service": "aquiles"})
}

// handleEngagement loads (POST) or reports (GET) the active engagement scope.
func (s *Server) handleEngagement(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		eng := s.scope.Engagement()
		if eng == nil {
			writeErr(w, http.StatusNotFound, "no engagement loaded")
			return
		}
		writeJSON(w, http.StatusOK, eng)
	case http.MethodPost:
		var eng scope.Engagement
		if err := json.NewDecoder(r.Body).Decode(&eng); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid engagement JSON: "+err.Error())
			return
		}
		if err := s.scope.Load(&eng); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, map[string]string{"engagement": eng.ID, "status": "loaded"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.mgr.Tasks())
	case http.MethodPost:
		var req StartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
			return
		}
		id, err := s.mgr.Start(req)
		if err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]string{"task_id": id})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTaskByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/v1/tasks/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing task id")
		return
	}
	switch r.Method {
	case http.MethodGet:
		rec, ok := s.mgr.Task(id)
		if !ok {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeJSON(w, http.StatusOK, rec)
	case http.MethodDelete:
		if !s.mgr.Cancel(id) {
			writeErr(w, http.StatusNotFound, "task not running")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"task_id": id, "status": "cancelled"})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleCampaigns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req LaunchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request: "+err.Error())
		return
	}
	camp, errs := s.orch.Launch(req)
	resp := map[string]any{"campaign": camp}
	if len(errs) > 0 {
		msgs := make([]string, len(errs))
		for i, e := range errs {
			msgs[i] = e.Error()
		}
		resp["skipped"] = msgs
	}
	writeJSON(w, http.StatusAccepted, resp)
}

func (s *Server) handleFindings(w http.ResponseWriter, r *http.Request) {
	min := assets.Severity(r.URL.Query().Get("min_severity"))
	if min == "" {
		min = assets.SevInfo
	}
	writeJSON(w, http.StatusOK, s.mgr.DB().Findings(min))
}

func (s *Server) handleAssets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.DB().Assets().List())
}

func (s *Server) handleStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.mgr.DB().Stats())
}

// --- middleware & helpers ---

func (s *Server) logging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		next.ServeHTTP(w, r)
		_ = start // hook point for structured request logging
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
