package policy

import (
	"strings"
	"testing"
	"time"
)

const routePolicy = `
version: 1
default_decision: deny
agents:
  a: {allow: [{tool: "*"}]}
  b: {allow: [{tool: "*"}]}
http:
  routes:
    - {name: exact, path: /mcp, agents: [a]}
    - {name: prefix, path: /team/*, methods: [post, get], agents: [a, b]}
    - {name: deep, path: /team/x/*, agents: [b], max_body_bytes: 100}
`

func TestMatchRoute(t *testing.T) {
	p, err := Parse([]byte(routePolicy))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		path, method string
		route        string
		res          MatchResult
	}{
		{"/mcp", "POST", "exact", Matched},
		{"/mcp", "GET", "exact", MethodNotAllowed},
		{"/mcp/extra", "POST", "", NoRoute},
		{"/team/y/z", "GET", "prefix", Matched},
		{"/team/x/z", "POST", "deep", Matched}, // longest prefix wins
		{"/team/x", "POST", "deep", Matched},   // prefix root itself
		{"/team", "POST", "prefix", Matched},
		{"/teams", "POST", "", NoRoute},
		{"/other", "POST", "", NoRoute},
	}
	for _, c := range cases {
		r, res := p.MatchRoute(c.path, c.method)
		name := ""
		if r != nil {
			name = r.Name
		}
		if res != c.res || (c.res == Matched && name != c.route) {
			t.Errorf("%s %s: got %q/%d want %q/%d", c.method, c.path, name, res, c.route, c.res)
		}
	}
	r, _ := p.MatchRoute("/team/x/z", "POST")
	if r.BodyLimit(5) != 100 || r.AllowsAgent("a") || !r.AllowsAgent("b") {
		t.Fatal("route attributes wrong")
	}
	if p2, _ := p.MatchRoute("/mcp", "POST"); p2.BodyLimit(5) != 5 || p2.BodyLimitOr(7) != 7 {
		t.Fatal("default body limit")
	}
	var nilRoute *Route
	if nilRoute.BodyLimitOr(9) != 9 || !nilRoute.ToolVisible("x") || nilRoute.CheckTool("x") != nil || nilRoute.RequiresApproval("x") {
		t.Fatal("nil route must be neutral")
	}
}

func TestDefaultRoute(t *testing.T) {
	p := mustParse(t, testPolicy)
	rs := p.Routes()
	if len(rs) != 1 || rs[0].Path != "/mcp" || !rs[0].AllowsAgent("docs") || !rs[0].AllowsAgent("wildcard") || rs[0].AllowsAgent("ghost") {
		t.Fatalf("implicit default route wrong: %+v", rs)
	}
	if _, res := p.MatchRoute("/mcp", "POST"); res != Matched {
		t.Fatal("default route should match POST /mcp")
	}
	mb, mr, me, to := p.Limits()
	if mb != DefaultMaxBodyBytes || mr != DefaultMaxResponseBytes || me != DefaultMaxEventBytes || to != DefaultUpstreamTimeoutSec {
		t.Fatal("default limits")
	}
}

func TestRouteToolRules(t *testing.T) {
	r := &Route{Name: "r", Tools: &RouteTools{Allow: []string{"read_*", "deploy"}, Deny: []string{"read_secret"}, RequireApproval: []string{"deploy"}}}
	for tool, want := range map[string]string{"read_file": "", "read_secret": "route.deny_list", "write": "route.not_allowed", "deploy": ""} {
		d := r.CheckTool(tool)
		if (d == nil) != (want == "") || (d != nil && d.Rule != want) {
			t.Errorf("%s: %+v want %q", tool, d, want)
		}
	}
	if !r.RequiresApproval("deploy") || r.RequiresApproval("read_file") {
		t.Fatal("approval rules")
	}
	if r.ToolVisible("read_secret") || r.ToolVisible("write") || !r.ToolVisible("read_file") {
		t.Fatal("visibility")
	}
	open := &Route{Name: "o", Tools: &RouteTools{Deny: []string{"x"}}}
	if !open.ToolVisible("y") || open.ToolVisible("x") {
		t.Fatal("deny-only route")
	}
}

func TestRouteParseErrors(t *testing.T) {
	base := "version: 1\ndefault_decision: deny\nagents:\n  a: {allow: [{tool: t}]}\nhttp:\n  routes:\n"
	bad := map[string]string{
		"no agents":       "    - {path: /x}\n",
		"unknown agent":   "    - {path: /x, agents: [ghost]}\n",
		"relative path":   "    - {path: x, agents: [a]}\n",
		"unclean path":    "    - {path: /a/../b, agents: [a]}\n",
		"trailing slash":  "    - {path: /a/, agents: [a]}\n",
		"bad method":      "    - {path: /x, agents: [a], methods: [PUT]}\n",
		"bad upstream":    "    - {path: /x, agents: [a], upstream: 'file:///etc'}\n",
		"negative body":   "    - {path: /x, agents: [a], max_body_bytes: -1}\n",
		"bad rate":        "    - {path: /x, agents: [a], rate_limit: {calls: 0, window_seconds: 5}}\n",
		"bad tool glob":   "    - {path: /x, agents: [a], tools: {allow: ['[']}}\n",
		"bad server glob": "    - {path: /x, agents: [a], server_requests: {allow: ['[']}}\n",
		"duplicate name":  "    - {name: n, path: /x, agents: [a]}\n    - {name: n, path: /y, agents: [a]}\n",
		"empty route":     "    -\n",
		"unknown field":   "    - {path: /x, agents: [a], agent: [a]}\n",
	}
	for name, routes := range bad {
		if _, err := Parse([]byte(base + routes)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
	if _, err := Parse([]byte("version: 1\ndefault_decision: deny\nhttp: {max_body_bytes: -5}\n")); err == nil {
		t.Error("negative limit must fail")
	}
	if _, err := Parse([]byte("version: 1\ndefault_decision: deny\nserver_requests: {deny: ['[']}\n")); err == nil {
		t.Error("bad global server_requests glob must fail")
	}
	if _, err := Parse([]byte(base + "    - {path: /ok/*, agents: [a], methods: [get, delete]}\n")); err != nil {
		t.Errorf("valid route rejected: %v", err)
	}
}

func TestEvaluateServerMessage(t *testing.T) {
	def := mustParse(t, "version: 1\ndefault_decision: deny\n")
	cfg := mustParse(t, "version: 1\ndefault_decision: deny\nserver_requests: {allow: [roots/list], deny: [notifications/secret]}\n")
	denyOnly := mustParse(t, "version: 1\ndefault_decision: deny\nserver_requests: {deny: [ping]}\n")
	route := &Route{Name: "r", ServerRequests: &ServerRequests{Allow: []string{"sampling/*"}}}
	type c struct {
		p       *Policy
		route   *Route
		method  string
		isReq   bool
		allowed bool
	}
	for i, tc := range []c{
		{def, nil, "ping", true, true},
		{def, nil, "sampling/createMessage", true, false},
		{def, nil, "elicitation/create", true, false},
		{def, nil, "roots/list", true, false},
		{def, nil, "notifications/progress", false, true},
		{cfg, nil, "roots/list", true, true},
		{cfg, nil, "ping", true, false}, // explicit allow list replaces the default
		{cfg, nil, "notifications/secret", false, false},
		{cfg, nil, "notifications/other", false, true},
		{denyOnly, nil, "ping", true, false},
		{denyOnly, nil, "roots/list", true, false},
		{cfg, route, "sampling/createMessage", true, true}, // route override
		{cfg, route, "roots/list", true, false},
	} {
		d := tc.p.EvaluateServerMessage(tc.route, tc.method, tc.isReq)
		if (d.Outcome == Allow) != tc.allowed || d.Reason == "" {
			t.Errorf("case %d (%s req=%v): %+v", i, tc.method, tc.isReq, d)
		}
	}
}

func TestAllowKey(t *testing.T) {
	now := time.Unix(100, 0)
	l := NewLimiter(func() time.Time { return now })
	for i := 0; i < 3; i++ {
		if ok, _ := l.AllowKey("k", 3, 10*time.Second); !ok {
			t.Fatal("within limit")
		}
	}
	ok, retry := l.AllowKey("k", 3, 10*time.Second)
	if ok || retry != 10*time.Second {
		t.Fatalf("want refusal with 10s retry, got %v %v", ok, retry)
	}
	now = now.Add(4 * time.Second)
	if _, retry := l.AllowKey("k", 3, 10*time.Second); retry != 6*time.Second {
		t.Fatalf("retry should shrink: %v", retry)
	}
	if ok, _ := l.AllowKey("other", 3, 10*time.Second); !ok {
		t.Fatal("keys are independent")
	}
	now = now.Add(11 * time.Second)
	if ok, _ := l.AllowKey("k", 3, 10*time.Second); !ok {
		t.Fatal("window resets")
	}
}

func TestLimiterPrunesExpiredWindows(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLimiter(func() time.Time { return now })
	for i := 0; i < 10005; i++ {
		l.AllowKey(strings.Repeat("k", 1)+string(rune('a'+i%26))+time.Duration(i).String(), 1, time.Second)
	}
	now = now.Add(time.Minute)
	l.AllowKey("fresh", 1, time.Second)
	l.mu.Lock()
	n := len(l.counts)
	l.mu.Unlock()
	if n > 10 {
		t.Fatalf("expired windows not pruned: %d", n)
	}
}

func TestLoadHTTPExamplePolicy(t *testing.T) {
	p, err := Load("../../examples/policies/http.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routes()) != 2 {
		t.Fatalf("routes: %d", len(p.Routes()))
	}
	if r, res := p.MatchRoute("/mcp/docs", "GET"); res != Matched || r.Name != "docs" {
		t.Fatal("docs route should allow GET")
	}
	if _, res := p.MatchRoute("/mcp/ops", "GET"); res != MethodNotAllowed {
		t.Fatal("ops route is POST only")
	}
}
