package policy

import (
	"fmt"
	"net/url"
	"path"
	"strings"
)

// Outcome is the result of a policy decision.
type Outcome string

const (
	Allow         Outcome = "allow"
	Deny          Outcome = "deny"
	NeedsApproval Outcome = "needs_approval"
)

// Decision explains why a call was allowed or blocked. Rule is a stable
// identifier suitable for alerting (e.g. "deny_list", "arg.path_prefix").
type Decision struct {
	Outcome Outcome `json:"outcome"`
	Rule    string  `json:"rule"`
	Reason  string  `json:"reason"`
}

func deny(rule, format string, a ...any) Decision {
	return Decision{Outcome: Deny, Rule: rule, Reason: fmt.Sprintf(format, a...)}
}

// ToolVisible reports whether a tool should appear in tools/list for the
// identity. Hiding tools reduces the attack surface a prompt-injected model
// can even ask for (least privilege at discovery time).
func (p *Policy) ToolVisible(agent, tool string) bool {
	a, ok := p.compiled[agent]
	if !ok {
		return false
	}
	for _, d := range a.deny {
		if globMatch(d, tool) {
			return false
		}
	}
	for _, r := range a.allow {
		if globMatch(r.tool, tool) {
			return true
		}
	}
	return false
}

// Evaluate decides a tools/call for an identity. Rate limiting is applied
// separately by the Limiter so that Evaluate stays pure and easy to test.
func (p *Policy) Evaluate(agent, tool string, args map[string]any) Decision {
	a, ok := p.compiled[agent]
	if !ok {
		return deny("unknown_agent", "identity %q has no policy", agent)
	}
	if tool == "" {
		return deny("malformed", "tools/call without a tool name")
	}
	for _, d := range a.deny {
		if globMatch(d, tool) {
			return deny("deny_list", "tool %q is on the deny list for %q", tool, agent)
		}
	}
	var lastErr *Decision
	for _, r := range a.allow {
		if !globMatch(r.tool, tool) {
			continue
		}
		if d := checkArgs(r, args); d != nil {
			lastErr = d
			continue // another rule for the same tool may still match
		}
		for _, ap := range a.approval {
			if globMatch(ap, tool) {
				return Decision{Outcome: NeedsApproval, Rule: "require_approval",
					Reason: fmt.Sprintf("tool %q is high-risk and needs human approval", tool)}
			}
		}
		return Decision{Outcome: Allow, Rule: "allow:" + r.tool, Reason: "matched allow rule"}
	}
	if lastErr != nil {
		return *lastErr
	}
	return deny("not_allowed", "tool %q is not on the allow list for %q (default deny)", tool, agent)
}

func checkArgs(r cRule, args map[string]any) *Decision {
	if r.schema != nil {
		if err := validateSchema(r.schema, args, "args"); err != nil {
			d := deny("arg.schema", "%v", err)
			return &d
		}
	}
	for name, c := range r.args {
		v, present := args[name]
		if !present {
			if c.Required {
				d := deny("arg.required", "argument %q is required", name)
				return &d
			}
			continue
		}
		s, isStr := v.(string)
		if !isStr {
			d := deny("arg.type", "argument %q must be a string", name)
			return &d
		}
		if c.MaxLength > 0 && len(s) > c.MaxLength {
			d := deny("arg.max_length", "argument %q exceeds %d bytes", name, c.MaxLength)
			return &d
		}
		if c.re != nil && !c.re.MatchString(s) {
			d := deny("arg.pattern", "argument %q does not match the allowed pattern", name)
			return &d
		}
		if len(c.PathPrefixes) > 0 && !pathAllowed(s, c.PathPrefixes) {
			d := deny("arg.path_prefix", "argument %q is outside the allowed roots %v", name, c.PathPrefixes)
			return &d
		}
		if len(c.URLHosts) > 0 {
			if err := urlAllowed(s, c.URLHosts, c.URLSchemes); err != nil {
				d := deny("arg.url", "argument %q rejected: %v", name, err)
				return &d
			}
		}
	}
	return nil
}

// pathAllowed cleans the path and requires it to be one of the roots or
// inside one. Relative paths are resolved against "/" so "../" tricks
// cannot climb above a root. NUL bytes are rejected outright.
func pathAllowed(p string, roots []string) bool {
	if strings.ContainsRune(p, 0) {
		return false
	}
	if !strings.HasPrefix(p, "/") {
		// relative paths are interpreted inside each root
		for _, root := range roots {
			joined := path.Clean(path.Join(path.Clean(root), p))
			if within(joined, path.Clean(root)) {
				return true
			}
		}
		return false
	}
	clean := path.Clean(p)
	for _, root := range roots {
		if within(clean, path.Clean(root)) {
			return true
		}
	}
	return false
}

func within(p, root string) bool {
	if root == "/" {
		return true
	}
	return p == root || strings.HasPrefix(p, root+"/")
}

func urlAllowed(raw string, hosts, schemes []string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("unparseable")
	}
	if len(schemes) == 0 {
		schemes = []string{"https"}
	}
	okScheme := false
	for _, s := range schemes {
		if strings.EqualFold(u.Scheme, s) {
			okScheme = true
		}
	}
	if !okScheme {
		return fmt.Errorf("scheme %q not allowed", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("credentials in URL not allowed")
	}
	h := strings.ToLower(u.Hostname())
	if h == "" {
		return fmt.Errorf("missing host")
	}
	for _, allowed := range hosts {
		allowed = strings.ToLower(allowed)
		if strings.HasPrefix(allowed, "*.") {
			if strings.HasSuffix(h, allowed[1:]) && h != allowed[2:] {
				return nil
			}
			continue
		}
		if h == allowed {
			return nil
		}
	}
	return fmt.Errorf("host %q not on allowlist", h)
}
