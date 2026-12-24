package traffic

import (
	"strings"
	"sync"
)

// Signal is a derived, interesting property of recorded traffic — the kind of
// hint a tester notices: an error leak, a reflected input, an auth header, a
// slow endpoint. Signals steer the planner toward promising surface.
type Signal struct {
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	ExchangeID string `json:"exchange_id"`
	Detail     string `json:"detail"`
	Weight     int    `json:"weight"`
}

// SignalExtractor turns raw exchanges into signals using cheap, deterministic
// heuristics. It holds no network logic — it only reads what the recorder saw.
type SignalExtractor struct {
	mu      sync.RWMutex
	signals []Signal
}

func newSignalExtractor() *SignalExtractor { return &SignalExtractor{} }

func (s *SignalExtractor) ingest(ex *Exchange) {
	var found []Signal
	resp := strings.ToLower(ex.Response)

	switch {
	case ex.Status >= 500:
		found = append(found, Signal{"server-error", ex.Target, ex.ID,
			"5xx response may indicate an unhandled condition", 3})
	case ex.Status == 401 || ex.Status == 403:
		found = append(found, Signal{"auth-boundary", ex.Target, ex.ID,
			"authentication/authorization boundary observed", 2})
	}

	for _, kw := range []string{"exception", "stack trace", "sql syntax", "traceback"} {
		if strings.Contains(resp, kw) {
			found = append(found, Signal{"error-leak", ex.Target, ex.ID,
				"response contains '" + kw + "'", 4})
			break
		}
	}
	for _, hdr := range []string{"server:", "x-powered-by:"} {
		if strings.Contains(resp, hdr) {
			found = append(found, Signal{"fingerprint", ex.Target, ex.ID,
				"technology banner exposed via " + strings.TrimSuffix(hdr, ":"), 1})
		}
	}
	if ex.Latency.Milliseconds() > 2000 {
		found = append(found, Signal{"slow-endpoint", ex.Target, ex.ID,
			"high latency; possible resource-intensive path", 1})
	}

	if len(found) == 0 {
		return
	}
	s.mu.Lock()
	s.signals = append(s.signals, found...)
	s.mu.Unlock()
}

// All returns a snapshot of extracted signals.
func (s *SignalExtractor) All() []Signal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]Signal(nil), s.signals...)
}

// TopFor returns the highest-weight signals for a target.
func (s *SignalExtractor) TopFor(target string) []Signal {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []Signal
	for _, sig := range s.signals {
		if sig.Target == target {
			out = append(out, sig)
		}
	}
	return out
}
