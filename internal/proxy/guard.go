// Package proxy contains the enforcement point that sits between an MCP
// client (the AI agent) and an MCP server, for stdio and streamable HTTP.
package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/approval"
	"github.com/phnoniusa-sudo/mcp-guard/internal/audit"
	"github.com/phnoniusa-sudo/mcp-guard/internal/identity"
	"github.com/phnoniusa-sudo/mcp-guard/internal/jsonrpc"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

// Guard makes and records every decision. One Guard is shared by all
// transports so stdio and HTTP enforce identical rules.
type Guard struct {
	Policy   *policy.Policy
	Limiter  *policy.Limiter
	PubKey   ed25519.PublicKey
	Approver approval.Approver
	Log      *audit.Logger
	Now      func() time.Time
}

// Verdict is the result of inspecting one client-to-server message.
type Verdict struct {
	Forward  bool
	Agent    string
	Response *jsonrpc.Message // error response to return when blocked
	IsList   bool             // tools/list: filter the server's reply
}

// Event is one audit record.
type Event struct {
	Dir      string   `json:"dir"`
	Agent    string   `json:"agent,omitempty"`
	Method   string   `json:"method,omitempty"`
	ID       string   `json:"id,omitempty"`
	Tool     string   `json:"tool,omitempty"`
	ArgKeys  []string `json:"arg_keys,omitempty"`
	ArgsHash string   `json:"args_sha256,omitempty"`
	Decision string   `json:"decision,omitempty"`
	Rule     string   `json:"rule,omitempty"`
	Reason   string   `json:"reason,omitempty"`
	Note     string   `json:"note,omitempty"`
}

func (g *Guard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g *Guard) log(e Event) {
	if g.Log != nil {
		_ = g.Log.Log(e)
	}
}

func block(id json.RawMessage, d policy.Decision) *jsonrpc.Message {
	m := jsonrpc.ErrorResponse(id, jsonrpc.CodePolicyDenied, "blocked by mcp-guard: "+d.Reason,
		map[string]string{"rule": d.Rule})
	return &m
}

// Inspect authenticates the caller (token re-verified on every message, so
// expiry takes effect mid-session) and applies policy to tools/call.
func (g *Guard) Inspect(ctx context.Context, token string, raw []byte) Verdict {
	var m jsonrpc.Message
	if len(raw) > 0 && raw[0] == '[' {
		d := policy.Decision{Outcome: policy.Deny, Rule: "batch", Reason: "JSON-RPC batches are not accepted"}
		g.log(Event{Dir: "c2s", Decision: "deny", Rule: d.Rule, Reason: d.Reason})
		return Verdict{Response: block(nil, d)}
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.JSONRPC != "2.0" {
		g.log(Event{Dir: "c2s", Decision: "deny", Rule: "malformed", Reason: "unparseable JSON-RPC"})
		r := jsonrpc.ErrorResponse(nil, jsonrpc.CodeParseError, "blocked by mcp-guard: malformed message", nil)
		return Verdict{Response: &r}
	}
	ev := Event{Dir: "c2s", Method: m.Method, ID: string(m.ID)}

	claims, err := identity.Verify(g.PubKey, token, g.now())
	if err != nil {
		d := policy.Decision{Outcome: policy.Deny, Rule: "identity", Reason: "agent identity rejected: " + err.Error()}
		ev.Decision, ev.Rule, ev.Reason = "deny", d.Rule, d.Reason
		g.log(ev)
		if m.IsRequest() {
			return Verdict{Response: block(m.ID, d)}
		}
		return Verdict{}
	}
	ev.Agent = claims.Sub

	switch m.Method {
	case "tools/list":
		ev.Decision = "allow"
		ev.Note = "response will be filtered to tools visible to this identity"
		g.log(ev)
		return Verdict{Forward: true, Agent: claims.Sub, IsList: true}
	case "tools/call":
		var p jsonrpc.ToolCallParams
		if err := json.Unmarshal(m.Params, &p); err != nil {
			d := policy.Decision{Outcome: policy.Deny, Rule: "malformed", Reason: "tools/call params unparseable"}
			ev.Decision, ev.Rule, ev.Reason = "deny", d.Rule, d.Reason
			g.log(ev)
			return Verdict{Response: block(m.ID, d), Agent: claims.Sub}
		}
		ev.Tool = p.Name
		ev.ArgKeys, ev.ArgsHash = summarize(p.Arguments)
		d := g.decide(ctx, claims.Sub, p, &ev)
		ev.Decision, ev.Rule, ev.Reason = string(d.Outcome), d.Rule, d.Reason
		g.log(ev)
		if d.Outcome != policy.Allow {
			return Verdict{Response: block(m.ID, d), Agent: claims.Sub}
		}
		return Verdict{Forward: true, Agent: claims.Sub}
	default:
		// initialize, notifications, ping, resources/*, prompts/*: forwarded
		// and logged. Tools are the high-risk surface this proxy governs.
		ev.Decision = "allow"
		g.log(ev)
		return Verdict{Forward: true, Agent: claims.Sub}
	}
}

func (g *Guard) decide(ctx context.Context, agent string, p jsonrpc.ToolCallParams, ev *Event) policy.Decision {
	if g.Limiter != nil {
		if d := g.Limiter.Allow(g.Policy, agent, p.Name); d != nil {
			return *d
		}
	}
	d := g.Policy.Evaluate(agent, p.Name, p.Arguments)
	if d.Outcome != policy.NeedsApproval {
		return d
	}
	ap := g.Approver
	if ap == nil {
		ap = approval.Deny{}
	}
	ok, note := ap.Approve(ctx, approval.Request{Agent: agent, Tool: p.Name, Args: p.Arguments, Reason: d.Reason})
	ev.Note = note
	if ok {
		return policy.Decision{Outcome: policy.Allow, Rule: "human_approved", Reason: note}
	}
	return policy.Decision{Outcome: policy.Deny, Rule: "approval_denied", Reason: d.Reason + "; " + note}
}

// summarize records argument names and a hash rather than raw values, so
// the audit log proves what was sent without storing secrets in clear text.
func summarize(args map[string]any) ([]string, string) {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b, _ := json.Marshal(args)
	s := sha256.Sum256(b)
	return keys, hex.EncodeToString(s[:])
}

// FilterServerMessage post-processes a server-to-client message. For a
// tools/list reply it removes tools the identity may not see.
func (g *Guard) FilterServerMessage(agent string, isList bool, raw []byte) []byte {
	var m jsonrpc.Message
	if err := json.Unmarshal(raw, &m); err != nil {
		g.log(Event{Dir: "s2c", Note: "unparseable server message dropped"})
		return nil
	}
	ev := Event{Dir: "s2c", Agent: agent, Method: m.Method, ID: string(m.ID)}
	if m.Method != "" {
		ev.Note = "server-initiated message forwarded"
		g.log(ev)
		return raw
	}
	if isList && len(m.Result) > 0 {
		var res map[string]json.RawMessage
		if err := json.Unmarshal(m.Result, &res); err == nil {
			var tools []map[string]any
			if err := json.Unmarshal(res["tools"], &tools); err == nil {
				kept := tools[:0]
				var hidden []string
				for _, t := range tools {
					name, _ := t["name"].(string)
					if g.Policy.ToolVisible(agent, name) {
						kept = append(kept, t)
					} else {
						hidden = append(hidden, name)
					}
				}
				res["tools"], _ = json.Marshal(kept)
				m.Result, _ = json.Marshal(res)
				ev.Note = fmt.Sprintf("tools/list filtered: %d visible, hidden=%v", len(kept), hidden)
				g.log(ev)
				out, _ := json.Marshal(m)
				return out
			}
		}
	}
	if m.Error != nil {
		ev.Note = "server error response"
	} else {
		ev.Note = fmt.Sprintf("result %d bytes", len(m.Result))
	}
	g.log(ev)
	return raw
}
