package policy

import (
	"strings"
	"testing"
	"time"
)

const testPolicy = `
version: 1
default_decision: deny
agents:
  docs:
    allow:
      - tool: read_file
        args:
          path: {required: true, path_prefixes: ["/sandbox/docs", "/srv/kb/"], max_length: 64}
      - tool: http_fetch
        args:
          url: {required: true, url_hosts: ["docs.example.com", "*.cdn.example.com"]}
      - tool: search_*
        args:
          q: {pattern: "[a-zA-Z0-9 ]{1,32}"}
      - tool: create_ticket
        schema:
          type: object
          required: [title, priority]
          additionalProperties: false
          properties:
            title: {type: string, maxLength: 20}
            priority: {type: integer, minimum: 1, maximum: 4}
            labels: {type: array, items: {type: string, enum: [bug, ops]}}
    deny: ["search_admin", "run_*"]
    require_approval: ["create_ticket"]
    rate_limit: {calls: 2, window_seconds: 10}
  wildcard:
    allow:
      - tool: "*"
    deny: ["run_shell"]
`

func mustParse(t *testing.T, s string) *Policy {
	t.Helper()
	p, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return p
}

func TestEvaluate(t *testing.T) {
	p := mustParse(t, testPolicy)
	cases := []struct {
		name, agent, tool string
		args              map[string]any
		want              Outcome
		rule              string
	}{
		{"allowed path", "docs", "read_file", map[string]any{"path": "/sandbox/docs/a.md"}, Allow, "allow:read_file"},
		{"root itself", "docs", "read_file", map[string]any{"path": "/sandbox/docs"}, Allow, "allow:read_file"},
		{"second root trailing slash", "docs", "read_file", map[string]any{"path": "/srv/kb/x"}, Allow, "allow:read_file"},
		{"relative inside", "docs", "read_file", map[string]any{"path": "a/b.md"}, Allow, "allow:read_file"},
		{"traversal", "docs", "read_file", map[string]any{"path": "/sandbox/docs/../../etc/passwd"}, Deny, "arg.path_prefix"},
		{"relative traversal", "docs", "read_file", map[string]any{"path": "../../etc/passwd"}, Deny, "arg.path_prefix"},
		{"prefix confusion", "docs", "read_file", map[string]any{"path": "/sandbox/docs-private/x"}, Deny, "arg.path_prefix"},
		{"nul byte", "docs", "read_file", map[string]any{"path": "/sandbox/docs/a\x00.md"}, Deny, "arg.path_prefix"},
		{"missing required", "docs", "read_file", map[string]any{}, Deny, "arg.required"},
		{"wrong type", "docs", "read_file", map[string]any{"path": 7.0}, Deny, "arg.type"},
		{"too long", "docs", "read_file", map[string]any{"path": "/sandbox/docs/" + strings.Repeat("a", 80)}, Deny, "arg.max_length"},
		{"allowed url", "docs", "http_fetch", map[string]any{"url": "https://docs.example.com/x"}, Allow, "allow:http_fetch"},
		{"wildcard host", "docs", "http_fetch", map[string]any{"url": "https://img.cdn.example.com/a.png"}, Allow, "allow:http_fetch"},
		{"wildcard apex not matched", "docs", "http_fetch", map[string]any{"url": "https://cdn.example.com/"}, Deny, "arg.url"},
		{"lookalike host", "docs", "http_fetch", map[string]any{"url": "https://docs.example.com.evil.example/"}, Deny, "arg.url"},
		{"http scheme", "docs", "http_fetch", map[string]any{"url": "http://docs.example.com/"}, Deny, "arg.url"},
		{"file scheme", "docs", "http_fetch", map[string]any{"url": "file:///etc/passwd"}, Deny, "arg.url"},
		{"userinfo", "docs", "http_fetch", map[string]any{"url": "https://u:p@docs.example.com/"}, Deny, "arg.url"},
		{"glob tool + pattern ok", "docs", "search_docs", map[string]any{"q": "audit logging"}, Allow, "allow:search_*"},
		{"pattern anchored", "docs", "search_docs", map[string]any{"q": "ok; DROP"}, Deny, "arg.pattern"},
		{"deny beats allow glob", "docs", "search_admin", map[string]any{"q": "x"}, Deny, "deny_list"},
		{"deny glob", "docs", "run_shell", nil, Deny, "deny_list"},
		{"default deny", "docs", "delete_repo", nil, Deny, "not_allowed"},
		{"unknown agent", "nobody", "read_file", nil, Deny, "unknown_agent"},
		{"empty tool", "docs", "", nil, Deny, "malformed"},
		{"approval needed", "docs", "create_ticket", map[string]any{"title": "disk full", "priority": 2.0}, NeedsApproval, "require_approval"},
		{"schema extra prop", "docs", "create_ticket", map[string]any{"title": "x", "priority": 2.0, "assignee": "root"}, Deny, "arg.schema"},
		{"schema required", "docs", "create_ticket", map[string]any{"title": "x"}, Deny, "arg.schema"},
		{"schema max", "docs", "create_ticket", map[string]any{"title": "x", "priority": 9.0}, Deny, "arg.schema"},
		{"schema integer", "docs", "create_ticket", map[string]any{"title": "x", "priority": 1.5}, Deny, "arg.schema"},
		{"schema maxLength", "docs", "create_ticket", map[string]any{"title": strings.Repeat("x", 21), "priority": 1.0}, Deny, "arg.schema"},
		{"schema enum items", "docs", "create_ticket", map[string]any{"title": "x", "priority": 1.0, "labels": []any{"bug", "root"}}, Deny, "arg.schema"},
		{"schema items ok", "docs", "create_ticket", map[string]any{"title": "x", "priority": 1.0, "labels": []any{"bug"}}, NeedsApproval, "require_approval"},
		{"wildcard agent", "wildcard", "anything", nil, Allow, "allow:*"},
		{"wildcard agent deny", "wildcard", "run_shell", nil, Deny, "deny_list"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := p.Evaluate(c.agent, c.tool, c.args)
			if d.Outcome != c.want || d.Rule != c.rule {
				t.Fatalf("got %s/%s (%s), want %s/%s", d.Outcome, d.Rule, d.Reason, c.want, c.rule)
			}
			if d.Reason == "" {
				t.Fatal("decision without reason")
			}
		})
	}
}

func TestToolVisible(t *testing.T) {
	p := mustParse(t, testPolicy)
	for tool, want := range map[string]bool{"read_file": true, "search_x": true, "search_admin": false, "run_shell": false, "other": false} {
		if got := p.ToolVisible("docs", tool); got != want {
			t.Errorf("%s: got %v want %v", tool, got, want)
		}
	}
	if p.ToolVisible("ghost", "read_file") {
		t.Error("unknown agent must see nothing")
	}
}

func TestParseErrors(t *testing.T) {
	bad := map[string]string{
		"version":       "version: 2\ndefault_decision: deny\n",
		"default allow": "version: 1\ndefault_decision: allow\n",
		"unknown field": "version: 1\ndefault_decision: deny\nagents:\n  a:\n    alow: []\n",
		"bad regex":     "version: 1\ndefault_decision: deny\nagents:\n  a:\n    allow:\n      - tool: t\n        args:\n          x: {pattern: \"(\"}\n",
		"no tool":       "version: 1\ndefault_decision: deny\nagents:\n  a:\n    allow:\n      - args: {}\n",
		"bad glob":      "version: 1\ndefault_decision: deny\nagents:\n  a:\n    allow:\n      - tool: \"[\"\n",
		"bad rate":      "version: 1\ndefault_decision: deny\nagents:\n  a:\n    rate_limit: {calls: 0, window_seconds: 1}\n",
		"approval mode": "version: 1\ndefault_decision: deny\napproval: {mode: maybe}\n",
		"approval cmd":  "version: 1\ndefault_decision: deny\napproval: {mode: command}\n",
		"empty agent":   "version: 1\ndefault_decision: deny\nagents:\n  a:\n",
		"not yaml":      "::::",
	}
	for name, s := range bad {
		if _, err := Parse([]byte(s)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLoadDemoPolicy(t *testing.T) {
	if _, err := Load("../../examples/policies/demo.yaml"); err != nil {
		t.Fatal(err)
	}
	if _, err := Load("does-not-exist.yaml"); err == nil {
		t.Fatal("expected error")
	}
}

func TestLimiter(t *testing.T) {
	p := mustParse(t, testPolicy)
	now := time.Unix(1000, 0)
	l := NewLimiter(func() time.Time { return now })
	if l.Allow(p, "docs", "a") != nil || l.Allow(p, "docs", "b") != nil {
		t.Fatal("first two calls should pass")
	}
	if d := l.Allow(p, "docs", "a"); d == nil || d.Rule != "rate_limit" {
		t.Fatal("third call should be limited")
	}
	now = now.Add(11 * time.Second)
	if l.Allow(p, "docs", "a") != nil {
		t.Fatal("window should reset")
	}
	if l.Allow(p, "wildcard", "a") != nil {
		t.Fatal("agent without limit should pass")
	}
}

func TestLimiterPerTool(t *testing.T) {
	p := mustParse(t, "version: 1\ndefault_decision: deny\nagents:\n  a:\n    rate_limit: {calls: 1, window_seconds: 60, per_tool: true}\n")
	l := NewLimiter(nil)
	if l.Allow(p, "a", "x") != nil || l.Allow(p, "a", "y") != nil {
		t.Fatal("different tools have separate budgets")
	}
	if l.Allow(p, "a", "x") == nil {
		t.Fatal("second x call should be limited")
	}
}
