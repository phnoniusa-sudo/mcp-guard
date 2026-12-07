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
	ID       json.RawMessage  // request id (empty for notifications)
}

// ReqMeta carries per-request context into Inspect (HTTP mode).
type ReqMeta struct {
	RequestID string
	Route     *policy.Route
}

func (m ReqMeta) stamp(e *Event) {
	e.RequestID = m.RequestID
	if m.Route != nil {
		e.Route = m.Route.Name
	}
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
	// HTTP mode only:
	RequestID string `json:"request_id,omitempty"`
	Route     string `json:"route,omitempty"`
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
	return g.InspectRequest(ctx, token, raw, ReqMeta{})
}

// Audit appends an event to the audit log (no-op without a log).
func (g *Guard) Audit(e Event) { g.log(e) }

// InspectRequest is Inspect with HTTP request context: the request id and
// route are written to every audit event and the route's tool policy is
// applied on top of the agent policy.
func (g *Guard) InspectRequest(ctx context.Context, token string, raw []byte, meta ReqMeta) Verdict {
	var m jsonrpc.Message
	if len(raw) > 0 && raw[0] == '[' {
		d := policy.Decision{Outcome: policy.Deny, Rule: "batch", Reason: "JSON-RPC batches are not accepted"}
		e := Event{Dir: "c2s", Decision: "deny", Rule: d.Rule, Reason: d.Reason}
		meta.stamp(&e)
		g.log(e)
		return Verdict{Response: block(nil, d)}
	}
	if err := json.Unmarshal(raw, &m); err != nil || m.JSONRPC != "2.0" {
		e := Event{Dir: "c2s", Decision: "deny", Rule: "malformed", Reason: "unparseable JSON-RPC"}
		meta.stamp(&e)
		g.log(e)
		r := jsonrpc.ErrorResponse(nil, jsonrpc.CodeParseError, "blocked by mcp-guard: malformed message", nil)
		return Verdict{Response: &r}
	}
	ev := Event{Dir: "c2s", Method: m.Method, ID: string(m.ID)}
	meta.stamp(&ev)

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
		return Verdict{Forward: true, Agent: claims.Sub, IsList: true, ID: m.ID}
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
		d := g.decide(ctx, claims.Sub, p, meta.Route, &ev)
		ev.Decision, ev.Rule, ev.Reason = string(d.Outcome), d.Rule, d.Reason
		g.log(ev)
		if d.Outcome != policy.Allow {
			return Verdict{Response: block(m.ID, d), Agent: claims.Sub}
		}
		return Verdict{Forward: true, Agent: claims.Sub, ID: m.ID}
	default:
		// initialize, notifications, ping, resources/*, prompts/*: forwarded
		// and logged. Tools are the high-risk surface this proxy governs.
		ev.Decision = "allow"
		g.log(ev)
		v := Verdict{Forward: true, Agent: claims.Sub}
		if m.Method != "" { // only requests are matched against responses later
			v.ID = m.ID
		}
		return v
	}
}

func (g *Guard) decide(ctx context.Context, agent string, p jsonrpc.ToolCallParams, route *policy.Route, ev *Event) policy.Decision {
	if d := route.CheckTool(p.Name); d != nil {
		return *d
	}
	if g.Limiter != nil {
		if d := g.Limiter.Allow(g.Policy, agent, p.Name); d != nil {
			return *d
		}
	}
	d := g.Policy.Evaluate(agent, p.Name, p.Arguments)
	if d.Outcome == policy.Allow && route.RequiresApproval(p.Name) {
		d = policy.Decision{Outcome: policy.NeedsApproval, Rule: "route.require_approval",
			Reason: fmt.Sprintf("tool %q needs human approval on route %q", p.Name, route.Name)}
	}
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

// ServerContext describes where a server-to-client message is headed.
type ServerContext struct {
	Agent     string
	Session   string // Mcp-Session-Id (HTTP) or "" (stdio)
	RequestID string
	Route     *policy.Route
	// Pending, when set, makes the filter drop responses whose id was not
	// requested by this agent/session, and tells it which responses are
	// tools/list replies. When nil, responses are not matched.
	Pending *Pending
	// IsList marks the message as a reply to tools/list when Pending is nil
	// (used by older callers and tests).
	IsList bool
}

// ServerOutcome is the result of filtering one server message. Forward is
// nil when the message is dropped. Reply, when set, is a JSON-RPC error that
// should be sent back to the server for a blocked server-initiated request,
// so the server does not wait forever.
type ServerOutcome struct {
	Forward []byte
	Reply   []byte
}

func (g *Guard) sev(sc ServerContext, e Event) {
	e.Dir = "s2c"
	e.Agent = sc.Agent
	e.RequestID = sc.RequestID
	if sc.Route != nil {
		e.Route = sc.Route.Name
	}
	g.log(e)
}

func isNullID(id json.RawMessage) bool { return len(id) == 0 || string(id) == "null" }

// FilterServer applies policy to one message from the MCP server:
//   - server-initiated requests (sampling, elicitation, roots/list, ...) must
//     be allowed by server_requests; blocked ones are dropped and answered
//     with an error;
//   - notifications are allowed unless denied;
//   - responses must match a request that was forwarded (unsolicited
//     responses are dropped);
//   - tools/list replies are filtered to the tools visible to the identity
//     and the route, failing closed if the reply cannot be parsed.
func (g *Guard) FilterServer(sc ServerContext, raw []byte) ServerOutcome {
	if len(raw) > 0 && raw[0] == '[' {
		g.sev(sc, Event{Decision: "deny", Rule: "batch", Reason: "JSON-RPC batches from the server are dropped"})
		return ServerOutcome{}
	}
	var m jsonrpc.Message
	if err := json.Unmarshal(raw, &m); err != nil || m.JSONRPC != "2.0" {
		g.sev(sc, Event{Decision: "deny", Rule: "malformed", Reason: "unparseable server message dropped"})
		return ServerOutcome{}
	}
	if m.Method != "" { // server-initiated request or notification
		isReq := !isNullID(m.ID)
		d := g.Policy.EvaluateServerMessage(sc.Route, m.Method, isReq)
		ev := Event{Method: m.Method, ID: string(m.ID), Decision: string(d.Outcome), Rule: d.Rule, Reason: d.Reason}
		g.sev(sc, ev)
		if d.Outcome != policy.Allow {
			if !isReq {
				return ServerOutcome{}
			}
			r := jsonrpc.ErrorResponse(m.ID, jsonrpc.CodePolicyDenied, "blocked by mcp-guard: "+d.Reason,
				map[string]string{"rule": d.Rule})
			b, _ := json.Marshal(r)
			return ServerOutcome{Reply: b}
		}
		return ServerOutcome{Forward: raw}
	}
	// A response.
	isList := sc.IsList
	if sc.Pending != nil {
		var ok bool
		if isNullID(m.ID) {
			ok = false
		} else {
			isList, ok = sc.Pending.Take(sc.Agent, sc.Session, string(m.ID))
		}
		if !ok {
			g.sev(sc, Event{ID: string(m.ID), Decision: "deny", Rule: "unsolicited_response",
				Reason: "response does not match a request from this agent; dropped"})
			return ServerOutcome{}
		}
	}
	ev := Event{ID: string(m.ID), Decision: "allow"}
	if isList && m.Error == nil {
		out, hidden, ok := g.filterToolList(sc, &m)
		if !ok {
			ev.Decision, ev.Rule, ev.Reason = "deny", "tools_list_malformed", "tools/list reply could not be parsed; dropped (fail closed)"
			g.sev(sc, ev)
			return ServerOutcome{}
		}
		ev.Note = fmt.Sprintf("tools/list filtered, hidden=%v", hidden)
		g.sev(sc, ev)
		return ServerOutcome{Forward: out}
	}
	if m.Error != nil {
		ev.Note = "server error response"
	} else {
		ev.Note = fmt.Sprintf("result %d bytes", len(m.Result))
	}
	g.sev(sc, ev)
	return ServerOutcome{Forward: raw}
}

func (g *Guard) filterToolList(sc ServerContext, m *jsonrpc.Message) (out []byte, hidden []string, ok bool) {
	var res map[string]json.RawMessage
	if json.Unmarshal(m.Result, &res) != nil || res["tools"] == nil {
		return nil, nil, false
	}
	var tools []map[string]any
	if json.Unmarshal(res["tools"], &tools) != nil {
		return nil, nil, false
	}
	kept := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		name, _ := t["name"].(string)
		if g.Policy.ToolVisible(sc.Agent, name) && sc.Route.ToolVisible(name) {
			kept = append(kept, t)
		} else {
			hidden = append(hidden, name)
		}
	}
	res["tools"], _ = json.Marshal(kept)
	m.Result, _ = json.Marshal(res)
	out, _ = json.Marshal(m)
	return out, hidden, true
}

// FilterServerMessage is the single-request convenience form of FilterServer
// used by simple callers: it returns the message to forward (nil = drop).
func (g *Guard) FilterServerMessage(agent string, isList bool, raw []byte) []byte {
	return g.FilterServer(ServerContext{Agent: agent, IsList: isList}, raw).Forward
}
