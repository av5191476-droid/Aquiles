package traffic

import (
	"regexp"
	"strings"
	"sync"
)

// Action is what an intercept rule does to a matching outbound request.
type Action string

const (
	ActionAllow   Action = "allow"
	ActionBlock   Action = "block"   // refuse to send
	ActionRedact  Action = "redact"  // strip sensitive content before sending/logging
	ActionFlag    Action = "flag"    // send but mark for operator review
)

// InterceptRule matches outbound requests by target and/or content and applies
// an Action. These are the safety rails that keep autonomous tools from
// sending destructive or out-of-policy payloads.
type InterceptRule struct {
	Name        string `json:"name"`
	TargetGlob  string `json:"target_glob,omitempty"`
	BodyPattern string `json:"body_pattern,omitempty"` // regexp
	Action      Action `json:"action"`
	Replacement string `json:"replacement,omitempty"` // for redact
	re          *regexp.Regexp
}

// InterceptRules is an ordered rule set; the first matching rule wins.
type InterceptRules struct {
	mu    sync.RWMutex
	rules []*InterceptRule
}

// NewInterceptRules returns a rule set pre-seeded with conservative defaults
// that block the most obviously destructive request content.
func NewInterceptRules() *InterceptRules {
	r := &InterceptRules{}
	_ = r.Add(&InterceptRule{
		Name:        "block-destructive-sql",
		BodyPattern: `(?i)\b(drop\s+table|truncate\s+table|delete\s+from\s+\w+\s*;?\s*$)`,
		Action:      ActionBlock,
	})
	_ = r.Add(&InterceptRule{
		Name:        "block-shell-rm",
		BodyPattern: `(?i)\brm\s+-rf\s+/`,
		Action:      ActionBlock,
	})
	_ = r.Add(&InterceptRule{
		Name:        "redact-authorization",
		BodyPattern: `(?i)authorization:\s*\S+`,
		Action:      ActionRedact,
		Replacement: "authorization: [REDACTED]",
	})
	return r
}

// Add compiles and appends a rule.
func (ir *InterceptRules) Add(rule *InterceptRule) error {
	if rule.BodyPattern != "" {
		re, err := regexp.Compile(rule.BodyPattern)
		if err != nil {
			return err
		}
		rule.re = re
	}
	ir.mu.Lock()
	ir.rules = append(ir.rules, rule)
	ir.mu.Unlock()
	return nil
}

// Verdict is the result of applying the rule set to a request.
type Verdict struct {
	Action  Action
	Rule    string
	Request string // possibly rewritten (for redact)
}

// Apply evaluates target+body against the rules and returns the first match,
// defaulting to allow.
func (ir *InterceptRules) Apply(target, body string) Verdict {
	ir.mu.RLock()
	defer ir.mu.RUnlock()
	for _, rule := range ir.rules {
		if rule.TargetGlob != "" && !globMatch(rule.TargetGlob, target) {
			continue
		}
		if rule.re != nil && !rule.re.MatchString(body) {
			continue
		}
		if rule.TargetGlob == "" && rule.re == nil {
			continue // a rule that matches nothing is inert
		}
		switch rule.Action {
		case ActionRedact:
			rewritten := body
			if rule.re != nil {
				rewritten = rule.re.ReplaceAllString(body, rule.Replacement)
			}
			return Verdict{Action: ActionRedact, Rule: rule.Name, Request: rewritten}
		default:
			return Verdict{Action: rule.Action, Rule: rule.Name, Request: body}
		}
	}
	return Verdict{Action: ActionAllow, Request: body}
}

func globMatch(glob, s string) bool {
	if glob == "*" {
		return true
	}
	if strings.HasPrefix(glob, "*") {
		return strings.HasSuffix(s, strings.TrimPrefix(glob, "*"))
	}
	if strings.HasSuffix(glob, "*") {
		return strings.HasPrefix(s, strings.TrimSuffix(glob, "*"))
	}
	return glob == s
}
