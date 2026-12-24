package scope

import (
	"testing"
	"time"
)

func mustLoad(t *testing.T, rules []Rule) *Guard {
	t.Helper()
	g := NewGuard()
	if err := g.Load(&Engagement{ID: "e", Authorization: "ref-123", Rules: rules}); err != nil {
		t.Fatalf("load: %v", err)
	}
	return g
}

func TestNoEngagementDeniesEverything(t *testing.T) {
	g := NewGuard()
	if g.Check("example.com", 443).Allowed {
		t.Fatal("expected deny with no engagement loaded")
	}
}

func TestExactAndWildcardHost(t *testing.T) {
	g := mustLoad(t, []Rule{
		{Pattern: "app.example.com", Allow: true},
		{Pattern: "*.corp.example.com", Allow: true},
	})
	cases := []struct {
		host string
		want bool
	}{
		{"app.example.com", true},
		{"api.corp.example.com", true},
		{"corp.example.com", true},
		{"evil.example.com", false},
		{"appxexample.com", false},
	}
	for _, c := range cases {
		if got := g.Check(c.host, 443).Allowed; got != c.want {
			t.Errorf("Check(%q)=%v want %v", c.host, got, c.want)
		}
	}
}

func TestCIDRMatch(t *testing.T) {
	g := mustLoad(t, []Rule{{Pattern: "10.0.0.0/24", Allow: true}})
	if !g.Check("10.0.0.5", 80).Allowed {
		t.Error("10.0.0.5 should be in 10.0.0.0/24")
	}
	if g.Check("10.0.1.5", 80).Allowed {
		t.Error("10.0.1.5 should be out of 10.0.0.0/24")
	}
}

func TestDenyRuleWins(t *testing.T) {
	g := mustLoad(t, []Rule{
		{Pattern: "10.0.0.0/8", Allow: true},
		{Pattern: "10.0.0.1", Allow: false, Note: "production db — hands off"},
	})
	if g.Check("10.0.0.1", 5432).Allowed {
		t.Error("explicit deny carve-out must win over broad allow")
	}
	if !g.Check("10.0.0.2", 80).Allowed {
		t.Error("other host in range should remain allowed")
	}
}

func TestPortNarrowing(t *testing.T) {
	g := mustLoad(t, []Rule{{Pattern: "host.test", Allow: true, Ports: []int{443}}})
	if !g.Check("host.test", 443).Allowed {
		t.Error("port 443 should be allowed")
	}
	if g.Check("host.test", 22).Allowed {
		t.Error("port 22 should not match a 443-only rule")
	}
}

func TestEngagementWindow(t *testing.T) {
	g := NewGuard()
	future := time.Now().Add(time.Hour)
	if err := g.Load(&Engagement{
		ID: "e", Authorization: "ref",
		NotBefore: future,
		Rules:     []Rule{{Pattern: "host.test", Allow: true}},
	}); err != nil {
		t.Fatalf("load: %v", err)
	}
	if g.Check("host.test", 80).Allowed {
		t.Error("work before the window opens must be denied")
	}
}

func TestLoadRejectsUnauthorized(t *testing.T) {
	g := NewGuard()
	if err := g.Load(&Engagement{ID: "e", Rules: []Rule{{Pattern: "x", Allow: true}}}); err == nil {
		t.Error("engagement without authorization reference must be rejected")
	}
	if err := g.Load(&Engagement{ID: "e", Authorization: "r"}); err == nil {
		t.Error("engagement without rules must be rejected")
	}
}
