package engine

import (
	"fmt"
	"time"

	"github.com/aquiles/aquiles/internal/scope"
	"github.com/aquiles/aquiles/internal/traffic"
)

// WireTools is the guarded path for any request that changes target state.
// Everything that mutates a system — a login attempt, a write, a replayed
// request — goes through Send so scope, intercept rules, rate limiting and
// evidence recording all apply uniformly. There is no unguarded send.
type WireTools struct {
	scope     *scope.Guard
	stateful  *traffic.StatefulGuard
	intercept *traffic.InterceptRules
	recorder  *traffic.Recorder
}

// NewWireTools assembles the stateful request path.
func NewWireTools(s *scope.Guard, g *traffic.StatefulGuard, i *traffic.InterceptRules, r *traffic.Recorder) *WireTools {
	return &WireTools{scope: s, stateful: g, intercept: i, recorder: r}
}

// Request describes a stateful send.
type Request struct {
	TaskID   string
	Host     string
	Port     int
	Protocol string
	Body     string
}

// SendResult reports what happened, including whether intercept rules altered
// or blocked the request.
type SendResult struct {
	Sent         bool
	Blocked      bool
	Redacted     bool
	Rule         string
	FinalBody    string
	ExchangeID   string
}

// transport actually puts bytes on the wire. It is injected so tests and the
// offline build can supply a no-op, while production wires in a real client.
type transport func(req Request) (response string, status int, latency time.Duration, err error)

// Send runs the full guarded pipeline for a stateful request.
func (w *WireTools) Send(req Request, tr transport) (SendResult, error) {
	target := fmt.Sprintf("%s:%d", req.Host, req.Port)

	// 1. Scope: may we touch this target at all?
	if err := w.scope.MustAllow(req.Host, req.Port); err != nil {
		return SendResult{}, err
	}

	// 2. Intercept rules: is the content allowed, and does it need redaction?
	verdict := w.intercept.Apply(target, req.Body)
	res := SendResult{Rule: verdict.Rule}
	switch verdict.Action {
	case traffic.ActionBlock:
		w.recorder.Record(&traffic.Exchange{
			TaskID: req.TaskID, Target: target, Protocol: req.Protocol,
			Request: req.Body, Response: "[BLOCKED by intercept rule " + verdict.Rule + "]",
			Meta: map[string]string{"intercept": "block"},
		})
		res.Blocked = true
		return res, nil
	case traffic.ActionRedact:
		req.Body = verdict.Request
		res.Redacted = true
	}
	res.FinalBody = req.Body

	// 3. Stateful guard: rate + concurrency.
	release, err := w.stateful.Acquire(target)
	if err != nil {
		return res, err
	}
	defer release()

	// 4. Send and record.
	if tr == nil {
		return res, fmt.Errorf("wiretools: no transport configured")
	}
	resp, status, latency, err := tr(req)
	ex := &traffic.Exchange{
		TaskID: req.TaskID, Target: target, Protocol: req.Protocol,
		Request: req.Body, Response: resp, Status: status, Latency: latency,
	}
	if res.Rule != "" {
		ex.Meta = map[string]string{"intercept": string(verdict.Action)}
	}
	w.recorder.Record(ex)
	res.ExchangeID = ex.ID
	if err != nil {
		return res, err
	}
	res.Sent = true
	return res, nil
}
