package policy

import (
	"fmt"
	"net/url"
	"path"
	"sort"
	"strings"
)

// Defaults for the HTTP front end (all overridable in the http: section).
const (
	DefaultMaxBodyBytes       = 1 << 20  // 1 MiB request bodies
	DefaultMaxResponseBytes   = 16 << 20 // 16 MiB buffered JSON responses
	DefaultMaxEventBytes      = 4 << 20  // 4 MiB per SSE event
	DefaultUpstreamTimeoutSec = 30
)

// HTTPConfig is the http: section of the policy file.
type HTTPConfig struct {
	MaxBodyBytes           int64    `yaml:"max_body_bytes"`
	MaxResponseBytes       int64    `yaml:"max_response_bytes"`
	MaxEventBytes          int      `yaml:"max_event_bytes"`
	UpstreamTimeoutSeconds int      `yaml:"upstream_timeout_seconds"`
	Routes                 []*Route `yaml:"routes"`

	routes []*Route // compiled; includes the implicit default route
}

// Route maps a URL path to an upstream MCP endpoint and carries the
// route-level policy. Route policy is an additional restriction: a tool call
// must be allowed by the agent policy AND by the route.
type Route struct {
	Name     string   `yaml:"name"`
	Path     string   `yaml:"path"` // exact, or a prefix when it ends in "/*"
	Methods  []string `yaml:"methods"`
	Upstream string   `yaml:"upstream"` // optional; defaults to the --upstream flag
	// Agents lists identities allowed to use this route. Required: a route
	// with no agents would be unusable, so it is rejected at load time.
	Agents       []string        `yaml:"agents"`
	MaxBodyBytes int64           `yaml:"max_body_bytes"`
	RateLimit    *RouteRateLimit `yaml:"rate_limit"`
	Tools        *RouteTools     `yaml:"tools"`
	// ServerRequests overrides the global server_requests rules for this route.
	ServerRequests *ServerRequests `yaml:"server_requests"`

	agents map[string]bool
}

// RouteRateLimit is a fixed-window limit per route (and per agent when
// PerAgent is true).
type RouteRateLimit struct {
	Calls         int  `yaml:"calls"`
	WindowSeconds int  `yaml:"window_seconds"`
	PerAgent      bool `yaml:"per_agent"`
}

// RouteTools narrows which tools are usable through a route.
type RouteTools struct {
	Allow           []string `yaml:"allow"` // empty = no extra restriction
	Deny            []string `yaml:"deny"`
	RequireApproval []string `yaml:"require_approval"`
}

// ServerRequests lists methods an MCP server may send to the client.
// Notifications (no id) are allowed unless denied. Requests (with an id)
// are allowed only if they match Allow (default: ping only).
type ServerRequests struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

func (s *ServerRequests) validate(where string) error {
	if s == nil {
		return nil
	}
	for _, g := range append(append([]string{}, s.Allow...), s.Deny...) {
		if _, err := path.Match(g, "x"); err != nil {
			return fmt.Errorf("policy: %s: bad glob %q", where, g)
		}
	}
	return nil
}

func (p *Policy) compileHTTP() error {
	h := &p.HTTP
	if h.MaxBodyBytes < 0 || h.MaxResponseBytes < 0 || h.MaxEventBytes < 0 || h.UpstreamTimeoutSeconds < 0 {
		return fmt.Errorf("policy: http limits must not be negative")
	}
	h.routes = nil
	seen := map[string]bool{}
	for i, r := range h.Routes {
		if r == nil {
			return fmt.Errorf("policy: http.routes[%d] is empty", i)
		}
		if r.Name == "" {
			r.Name = fmt.Sprintf("route-%d", i+1)
		}
		where := fmt.Sprintf("http route %q", r.Name)
		if seen[r.Name] {
			return fmt.Errorf("policy: duplicate route name %q", r.Name)
		}
		seen[r.Name] = true
		if !strings.HasPrefix(r.Path, "/") || r.Path != path.Clean(strings.TrimSuffix(r.Path, "/*")) && !strings.HasSuffix(r.Path, "/*") {
			return fmt.Errorf("policy: %s: path %q must be a clean absolute path (optionally ending in /*)", where, r.Path)
		}
		if len(r.Methods) == 0 {
			r.Methods = []string{"POST"}
		}
		for i, m := range r.Methods {
			m = strings.ToUpper(m)
			if m != "POST" && m != "GET" && m != "DELETE" {
				return fmt.Errorf("policy: %s: method %q not supported (POST, GET, DELETE)", where, m)
			}
			r.Methods[i] = m
		}
		if r.Upstream != "" {
			if err := ValidateUpstream(r.Upstream); err != nil {
				return fmt.Errorf("policy: %s: %w", where, err)
			}
		}
		if len(r.Agents) == 0 {
			return fmt.Errorf("policy: %s: agents is required (routes are deny by default)", where)
		}
		r.agents = map[string]bool{}
		for _, a := range r.Agents {
			if _, ok := p.compiled[a]; !ok {
				return fmt.Errorf("policy: %s: agent %q is not defined under agents", where, a)
			}
			r.agents[a] = true
		}
		if r.MaxBodyBytes < 0 {
			return fmt.Errorf("policy: %s: max_body_bytes must not be negative", where)
		}
		if rl := r.RateLimit; rl != nil && (rl.Calls <= 0 || rl.WindowSeconds <= 0) {
			return fmt.Errorf("policy: %s: rate_limit needs positive calls and window_seconds", where)
		}
		if r.Tools != nil {
			for _, g := range append(append(append([]string{}, r.Tools.Allow...), r.Tools.Deny...), r.Tools.RequireApproval...) {
				if _, err := path.Match(g, "x"); err != nil {
					return fmt.Errorf("policy: %s: bad tool glob %q", where, g)
				}
			}
		}
		if err := r.ServerRequests.validate(where + " server_requests"); err != nil {
			return err
		}
		h.routes = append(h.routes, r)
	}
	if len(h.routes) == 0 {
		// Backwards compatible default: one route at /mcp for POST, usable by
		// every identity that has an agent policy. Agent policy still applies.
		names := make([]string, 0, len(p.compiled))
		ag := map[string]bool{}
		for n := range p.compiled {
			names = append(names, n)
			ag[n] = true
		}
		sort.Strings(names)
		h.routes = []*Route{{Name: "default", Path: "/mcp", Methods: []string{"POST"}, Agents: names, agents: ag}}
	}
	return nil
}

// ValidateUpstream checks an upstream URL: http or https with a host.
func ValidateUpstream(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("upstream %q must be an http(s) URL with a host", raw)
	}
	return nil
}

// Routes returns the compiled routes (including the implicit default).
func (p *Policy) Routes() []*Route { return p.HTTP.routes }

// Limits returns the HTTP limits with defaults applied.
func (p *Policy) Limits() (maxBody, maxResp int64, maxEvent int, upstreamTimeoutSec int) {
	maxBody, maxResp, maxEvent, upstreamTimeoutSec = p.HTTP.MaxBodyBytes, p.HTTP.MaxResponseBytes, p.HTTP.MaxEventBytes, p.HTTP.UpstreamTimeoutSeconds
	if maxBody == 0 {
		maxBody = DefaultMaxBodyBytes
	}
	if maxResp == 0 {
		maxResp = DefaultMaxResponseBytes
	}
	if maxEvent == 0 {
		maxEvent = DefaultMaxEventBytes
	}
	if upstreamTimeoutSec == 0 {
		upstreamTimeoutSec = DefaultUpstreamTimeoutSec
	}
	return
}

// MatchResult says why a route lookup failed.
type MatchResult int

// Route lookup results.
const (
	Matched MatchResult = iota
	NoRoute
	MethodNotAllowed
)

// MatchRoute finds the most specific route for a request path and method.
// Exact paths beat prefixes; longer prefixes beat shorter ones.
func (p *Policy) MatchRoute(urlPath, method string) (*Route, MatchResult) {
	var best *Route
	bestLen := -1
	for _, r := range p.HTTP.routes {
		l := -1
		switch {
		case r.Path == urlPath:
			l = 1 << 20 // exact match always wins
		case strings.HasSuffix(r.Path, "/*"):
			prefix := strings.TrimSuffix(r.Path, "*") // keeps trailing slash
			if strings.HasPrefix(urlPath, prefix) || urlPath+"/" == prefix {
				l = len(prefix)
			}
		}
		if l > bestLen {
			best, bestLen = r, l
		}
	}
	if best == nil {
		return nil, NoRoute
	}
	for _, m := range best.Methods {
		if m == method {
			return best, Matched
		}
	}
	return best, MethodNotAllowed
}

// AllowsAgent reports whether the identity may use the route.
func (r *Route) AllowsAgent(agent string) bool { return r.agents[agent] }

// BodyLimit returns the route's request-size limit, or def when unset.
func (r *Route) BodyLimit(def int64) int64 {
	if r.MaxBodyBytes > 0 {
		return r.MaxBodyBytes
	}
	return def
}

// ToolVisible reports whether the route lets a tool appear in tools/list.
func (r *Route) ToolVisible(tool string) bool {
	if r == nil || r.Tools == nil {
		return true
	}
	for _, d := range r.Tools.Deny {
		if globMatch(d, tool) {
			return false
		}
	}
	return len(r.Tools.Allow) == 0 || matchAny(r.Tools.Allow, tool)
}

// CheckTool applies the route-level tool rules. A nil result means the route
// has no objection.
func (r *Route) CheckTool(tool string) *Decision {
	if r == nil || r.Tools == nil {
		return nil
	}
	for _, d := range r.Tools.Deny {
		if globMatch(d, tool) {
			d := deny("route.deny_list", "tool %q is denied on route %q", tool, r.Name)
			return &d
		}
	}
	if len(r.Tools.Allow) > 0 && !matchAny(r.Tools.Allow, tool) {
		d := deny("route.not_allowed", "tool %q is not allowed on route %q", tool, r.Name)
		return &d
	}
	return nil
}

// RequiresApproval reports whether the route adds a human-approval step.
func (r *Route) RequiresApproval(tool string) bool {
	return r != nil && r.Tools != nil && matchAny(r.Tools.RequireApproval, tool)
}

func matchAny(globs []string, name string) bool {
	for _, g := range globs {
		if globMatch(g, name) {
			return true
		}
	}
	return false
}

// EvaluateServerMessage decides whether a message initiated by the MCP
// server (request or notification) may reach the client. route may be nil.
func (p *Policy) EvaluateServerMessage(route *Route, method string, isRequest bool) Decision {
	rules := p.ServerRequests
	if route != nil && route.ServerRequests != nil {
		rules = route.ServerRequests
	}
	var allow, denyList []string
	if rules != nil {
		allow, denyList = rules.Allow, rules.Deny
	}
	if rules == nil || (len(rules.Allow) == 0 && isRequest) {
		allow = []string{"ping"}
	}
	if matchAny(denyList, method) {
		return deny("server_request.deny_list", "server-initiated %q is on the deny list", method)
	}
	if !isRequest {
		return Decision{Outcome: Allow, Rule: "server_notification", Reason: "notification allowed"}
	}
	if matchAny(allow, method) {
		return Decision{Outcome: Allow, Rule: "server_request.allow", Reason: "server request allowed"}
	}
	return deny("server_request.not_allowed", "server-initiated request %q is not allowed (default deny)", method)
}

// BodyLimitOr is BodyLimit that tolerates a nil route.
func (r *Route) BodyLimitOr(def int64) int64 {
	if r == nil {
		return def
	}
	return r.BodyLimit(def)
}
