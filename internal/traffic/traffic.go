// Package traffic records the request/response evidence behind every finding
// and derives signals from it. It mirrors the "Traffic evidence" group of the
// Aquiles architecture: a recorder feeds signal extraction and causal
// analysis, while the stateful guard and intercept rules gate what tools may
// send.
package traffic

import (
	"sync"
	"time"
)

// Exchange is one recorded interaction with a target. It is deliberately
// protocol-light so HTTP, raw TCP probes and tool I/O can all be logged.
type Exchange struct {
	ID        string            `json:"id"`
	TaskID    string            `json:"task_id"`
	Target    string            `json:"target"`
	Protocol  string            `json:"protocol"` // "http", "tcp", "tool"
	Request   string            `json:"request"`
	Response  string            `json:"response"`
	Status    int               `json:"status,omitempty"`
	Latency   time.Duration     `json:"latency"`
	Meta      map[string]string `json:"meta,omitempty"`
	At        time.Time         `json:"at"`
}

// Recorder is the append-only evidence log. Every tool writes here so findings
// are always backed by reproducible traffic.
type Recorder struct {
	mu        sync.RWMutex
	exchanges []*Exchange
	signals   *SignalExtractor
	causal    *CausalAnalyzer
}

// NewRecorder wires the recorder to its downstream analyzers.
func NewRecorder() *Recorder {
	r := &Recorder{}
	r.signals = newSignalExtractor()
	r.causal = newCausalAnalyzer()
	return r
}

// Signals exposes the signal extractor.
func (r *Recorder) Signals() *SignalExtractor { return r.signals }

// Causal exposes the causal analyzer.
func (r *Recorder) Causal() *CausalAnalyzer { return r.causal }

// Record stores an exchange and fans it out to signal + causal analysis.
func (r *Recorder) Record(ex *Exchange) {
	if ex.At.IsZero() {
		ex.At = time.Now()
	}
	r.mu.Lock()
	if ex.ID == "" {
		ex.ID = "ex-" + itoa(len(r.exchanges)+1)
	}
	r.exchanges = append(r.exchanges, ex)
	r.mu.Unlock()

	r.signals.ingest(ex)
	r.causal.observe(ex)
}

// ForTask returns every exchange recorded for a task.
func (r *Recorder) ForTask(taskID string) []*Exchange {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*Exchange
	for _, ex := range r.exchanges {
		if ex.TaskID == taskID {
			out = append(out, ex)
		}
	}
	return out
}

// Count returns the number of recorded exchanges.
func (r *Recorder) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.exchanges)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
