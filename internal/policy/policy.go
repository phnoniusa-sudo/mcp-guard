// Package policy implements the mcp-guard policy engine: per-agent tool
// allow/deny lists, argument constraints, rate limits and approval rules.
//
// Evaluation is deny-by-default: a tool call is allowed only if the calling
// identity has a matching allow rule, no matching deny rule, and every
// argument constraint on that rule passes.
package policy

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// Policy is the top-level YAML document.
type Policy struct {
	Version int `yaml:"version"`
	// DefaultDecision must be "deny" (the only supported value); it is kept
	// explicit in the file so reviewers can see the posture at a glance.
	DefaultDecision string            `yaml:"default_decision"`
	Agents          map[string]*Agent `yaml:"agents"`
	Approval        ApprovalConfig    `yaml:"approval"`
	// HTTP configures the streamable-HTTP front end (routes, limits).
	HTTP HTTPConfig `yaml:"http"`
	// ServerRequests restricts messages the MCP server may initiate
	// (sampling, elicitation, roots/list, ...). Deny by default except ping.
	ServerRequests *ServerRequests    `yaml:"server_requests"`
	compiled       map[string]*cAgent `yaml:"-"`
}

// ApprovalConfig configures the human-approval hook.
type ApprovalConfig struct {
	// Mode is "deny" (no human available: high-risk calls are blocked) or
	// "command" (run an external approver; exit code 0 means approved).
	Mode    string   `yaml:"mode"`
	Command []string `yaml:"command"`
	// TimeoutSeconds bounds how long the approver may take (default 60).
	TimeoutSeconds int `yaml:"timeout_seconds"`
}

// Agent holds the rules for one non-human identity (the token subject).
type Agent struct {
	Description string     `yaml:"description"`
	Allow       []ToolRule `yaml:"allow"`
	Deny        []string   `yaml:"deny"`
	RateLimit   *RateLimit `yaml:"rate_limit"`
	Approval    []string   `yaml:"require_approval"`
}

// RateLimit is a fixed-window limit applied per agent (and per tool when
// PerTool is true).
type RateLimit struct {
	Calls         int  `yaml:"calls"`
	WindowSeconds int  `yaml:"window_seconds"`
	PerTool       bool `yaml:"per_tool"`
}

// ToolRule allows one tool (exact name or glob such as "fs_*") with optional
// argument constraints.
type ToolRule struct {
	Tool string             `yaml:"tool"`
	Args map[string]ArgRule `yaml:"args"`
	// Schema is an optional JSON-Schema subset applied to the whole
	// arguments object (type/properties/required/additionalProperties/
	// enum/pattern/maxLength/minimum/maximum).
	Schema map[string]any `yaml:"schema"`
}

// ArgRule constrains a single named argument.
type ArgRule struct {
	Required bool `yaml:"required"`
	// Pattern is an anchored regular expression the string value must match.
	Pattern string `yaml:"pattern"`
	// PathPrefixes lists allowed directory roots. Values are cleaned and
	// must stay inside one of the roots ("../" escapes are rejected).
	PathPrefixes []string `yaml:"path_prefixes"`
	// URLHosts lists allowed hosts for URL arguments (exact or "*.example.com").
	URLHosts []string `yaml:"url_hosts"`
	// URLSchemes lists allowed schemes (default: https only).
	URLSchemes []string `yaml:"url_schemes"`
	MaxLength  int      `yaml:"max_length"`
}

type cAgent struct {
	src      *Agent
	allow    []cRule
	deny     []string
	approval []string
}

type cRule struct {
	tool   string
	args   map[string]cArg
	schema map[string]any
}

type cArg struct {
	ArgRule
	re *regexp.Regexp
}

// Load reads and compiles a policy file.
func Load(file string) (*Policy, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse compiles a policy from YAML bytes. Unknown fields are rejected so a
// typo cannot silently weaken a rule.
func Parse(b []byte) (*Policy, error) {
	var p Policy
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := p.compile(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Policy) compile() error {
	if p.Version != 1 {
		return fmt.Errorf("policy: unsupported version %d (want 1)", p.Version)
	}
	if p.DefaultDecision != "deny" {
		return fmt.Errorf("policy: default_decision must be \"deny\"")
	}
	switch p.Approval.Mode {
	case "", "deny":
		p.Approval.Mode = "deny"
	case "command":
		if len(p.Approval.Command) == 0 {
			return fmt.Errorf("policy: approval.mode=command needs approval.command")
		}
	default:
		return fmt.Errorf("policy: unknown approval.mode %q", p.Approval.Mode)
	}
	p.compiled = map[string]*cAgent{}
	for name, a := range p.Agents {
		if a == nil {
			return fmt.Errorf("policy: agent %q is empty", name)
		}
		ca := &cAgent{src: a, deny: a.Deny, approval: a.Approval}
		for i, r := range a.Allow {
			if r.Tool == "" {
				return fmt.Errorf("policy: agent %q allow[%d] has no tool", name, i)
			}
			if _, err := path.Match(r.Tool, "x"); err != nil {
				return fmt.Errorf("policy: agent %q bad tool glob %q", name, r.Tool)
			}
			cr := cRule{tool: r.Tool, args: map[string]cArg{}, schema: r.Schema}
			for an, ar := range r.Args {
				c := cArg{ArgRule: ar}
				if ar.Pattern != "" {
					re, err := regexp.Compile("^(?:" + ar.Pattern + ")$")
					if err != nil {
						return fmt.Errorf("policy: agent %q tool %q arg %q: %w", name, r.Tool, an, err)
					}
					c.re = re
				}
				cr.args[an] = c
			}
			ca.allow = append(ca.allow, cr)
		}
		if rl := a.RateLimit; rl != nil && (rl.Calls <= 0 || rl.WindowSeconds <= 0) {
			return fmt.Errorf("policy: agent %q rate_limit needs positive calls and window_seconds", name)
		}
		p.compiled[name] = ca
	}
	if err := p.compileHTTP(); err != nil {
		return err
	}
	return p.ServerRequests.validate("server_requests")
}

// Agent returns the raw rules for an identity (nil if unknown).
func (p *Policy) Agent(id string) *Agent {
	if a, ok := p.compiled[id]; ok {
		return a.src
	}
	return nil
}

func globMatch(pattern, name string) bool {
	ok, _ := path.Match(pattern, name)
	return ok
}
