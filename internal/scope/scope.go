// Package scope is the authorization core of Aquiles.
//
// Nothing in the engine is allowed to touch a target that is not explicitly
// authorized here. Every tool invocation is checked against the active
// engagement scope before it runs. This is a hard safety boundary: an
// out-of-scope target is refused, logged, and never reached.
package scope

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

// Rule describes one authorized (or explicitly forbidden) target pattern.
type Rule struct {
	// Pattern is a host, domain glob ("*.example.com"), CIDR ("10.0.0.0/8"),
	// or exact IP. Matching is case-insensitive for hostnames.
	Pattern string `json:"pattern"`
	// Allow is true for in-scope targets, false for carve-outs that must
	// never be touched even if a broader allow rule would match them.
	Allow bool `json:"allow"`
	// Ports optionally narrows the rule to specific ports. Empty means any.
	Ports []int `json:"ports,omitempty"`
	Note  string `json:"note,omitempty"`
}

// Engagement is a signed authorization window for a body of testing work.
type Engagement struct {
	ID            string    `json:"id"`
	Client        string    `json:"client"`
	Authorization string    `json:"authorization"` // reference to the signed RoE / contract
	NotBefore     time.Time `json:"not_before"`
	NotAfter      time.Time `json:"not_after"`
	Rules         []Rule    `json:"rules"`
}

// Decision is the outcome of a scope check.
type Decision struct {
	Allowed bool
	Reason  string
	Rule    *Rule
}

// Guard evaluates targets against the active engagement. It is safe for
// concurrent use; the engine shares a single Guard across all workers.
type Guard struct {
	mu  sync.RWMutex
	eng *Engagement
}

// NewGuard returns a Guard with no engagement loaded. Until Load is called,
// every check is denied.
func NewGuard() *Guard { return &Guard{} }

// Load installs an engagement after validating it. A nil or empty engagement
// is rejected so the engine can never run "open".
func (g *Guard) Load(e *Engagement) error {
	if e == nil {
		return fmt.Errorf("scope: nil engagement")
	}
	if strings.TrimSpace(e.Authorization) == "" {
		return fmt.Errorf("scope: engagement %q has no authorization reference", e.ID)
	}
	if len(e.Rules) == 0 {
		return fmt.Errorf("scope: engagement %q has no rules", e.ID)
	}
	if !e.NotAfter.IsZero() && e.NotAfter.Before(e.NotBefore) {
		return fmt.Errorf("scope: engagement %q window ends before it begins", e.ID)
	}
	for i, r := range e.Rules {
		if _, err := compile(r.Pattern); err != nil {
			return fmt.Errorf("scope: rule %d (%q): %w", i, r.Pattern, err)
		}
	}
	g.mu.Lock()
	g.eng = e
	g.mu.Unlock()
	return nil
}

// Engagement returns the active engagement, or nil.
func (g *Guard) Engagement() *Engagement {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.eng
}

// Check decides whether host:port may be contacted right now. Deny rules win
// over allow rules, and an unmatched target is denied by default.
func (g *Guard) Check(host string, port int) Decision {
	g.mu.RLock()
	eng := g.eng
	g.mu.RUnlock()

	if eng == nil {
		return Decision{Reason: "no engagement loaded"}
	}
	now := time.Now()
	if !eng.NotBefore.IsZero() && now.Before(eng.NotBefore) {
		return Decision{Reason: "engagement window has not opened"}
	}
	if !eng.NotAfter.IsZero() && now.After(eng.NotAfter) {
		return Decision{Reason: "engagement window has closed"}
	}

	host = strings.ToLower(strings.TrimSpace(host))
	var matchedAllow *Rule

	for i := range eng.Rules {
		r := &eng.Rules[i]
		m, err := compile(r.Pattern)
		if err != nil {
			continue // already validated at Load; skip defensively
		}
		if !m.match(host) {
			continue
		}
		if len(r.Ports) > 0 && !containsPort(r.Ports, port) {
			continue
		}
		if !r.Allow {
			// Explicit carve-out: refuse immediately.
			return Decision{Allowed: false, Reason: "target explicitly out of scope", Rule: r}
		}
		if matchedAllow == nil {
			matchedAllow = r
		}
	}

	if matchedAllow != nil {
		return Decision{Allowed: true, Reason: "in scope", Rule: matchedAllow}
	}
	return Decision{Allowed: false, Reason: "target not in authorized scope"}
}

// MustAllow is a convenience that returns an error for denied targets, used by
// tools that want to fail fast.
func (g *Guard) MustAllow(host string, port int) error {
	d := g.Check(host, port)
	if !d.Allowed {
		return fmt.Errorf("scope denied %s:%d (%s)", host, port, d.Reason)
	}
	return nil
}

func containsPort(ports []int, p int) bool {
	for _, x := range ports {
		if x == p {
			return true
		}
	}
	return false
}

// matcher is a compiled rule pattern.
type matcher struct {
	ipnet  *net.IPNet // non-nil for CIDR
	ip     net.IP     // non-nil for exact IP
	glob   string     // non-empty for hostname glob/exact
	suffix bool       // glob is a "*.domain" suffix match
}

func compile(pattern string) (matcher, error) {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return matcher{}, fmt.Errorf("empty pattern")
	}
	if _, ipnet, err := net.ParseCIDR(p); err == nil {
		return matcher{ipnet: ipnet}, nil
	}
	if ip := net.ParseIP(p); ip != nil {
		return matcher{ip: ip}, nil
	}
	if strings.HasPrefix(p, "*.") {
		return matcher{glob: strings.TrimPrefix(p, "*."), suffix: true}, nil
	}
	if strings.ContainsAny(p, "*?[]/") {
		return matcher{}, fmt.Errorf("unsupported wildcard in hostname")
	}
	return matcher{glob: p}, nil
}

func (m matcher) match(host string) bool {
	switch {
	case m.ipnet != nil:
		ip := net.ParseIP(host)
		return ip != nil && m.ipnet.Contains(ip)
	case m.ip != nil:
		ip := net.ParseIP(host)
		return ip != nil && m.ip.Equal(ip)
	case m.suffix:
		return host == m.glob || strings.HasSuffix(host, "."+m.glob)
	default:
		return host == m.glob
	}
}
