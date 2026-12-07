package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

// HTTP is the streamable-HTTP front end. It is the innermost handler of the
// middleware pipeline built by Server (request id, logging, route matching,
// size limits, authentication, route authorization, route rate limits), but
// also works standalone: it re-verifies the token itself via the Guard.
//
// Supported methods: POST (one JSON-RPC message), GET (server-to-client SSE
// stream) and DELETE (end session), each only where a route allows it.
// Every response from the upstream, whether a single JSON body or an SSE
// stream, passes through Guard.FilterServer.
type HTTP struct {
	Guard    *Guard
	Upstream string // default upstream for routes without their own
	Client   *http.Client
	Logger   *slog.Logger
	// Draining is closed when graceful shutdown begins; open SSE streams are
	// then ended so the drain can finish (clients reconnect with Last-Event-ID).
	Draining <-chan struct{}

	once     sync.Once
	pending  *Pending
	sessions *sessionTable
}

func (h *HTTP) init() {
	h.once.Do(func() {
		h.pending = NewPending(10*time.Minute, 10000)
		h.sessions = newSessionTable(10000)
		if h.Client == nil {
			h.Client = NewUpstreamClient(policy.DefaultUpstreamTimeoutSec)
		}
		if h.Logger == nil {
			h.Logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
		}
	})
}

// NewUpstreamClient returns a client for talking to MCP servers: bounded
// time to first response byte, no overall timeout (SSE streams are long
// lived) and redirects are never followed, so an upstream cannot bounce the
// proxy to another host.
func NewUpstreamClient(headerTimeoutSec int) *http.Client {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.ResponseHeaderTimeout = time.Duration(headerTimeoutSec) * time.Second
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// sessionTable binds Mcp-Session-Id values to the agent that created them,
// so one agent cannot use another agent's session even if the id leaks.
type sessionTable struct {
	mu  sync.Mutex
	m   map[string]string
	max int
}

func newSessionTable(max int) *sessionTable { return &sessionTable{m: map[string]string{}, max: max} }

// check is true when the session is unknown or bound to this agent.
func (s *sessionTable) check(agent, id string) bool {
	if id == "" {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	owner, ok := s.m[id]
	return !ok || owner == agent
}

func (s *sessionTable) bind(agent, id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[id]; !ok && len(s.m) < s.max {
		s.m[id] = agent
	}
}

func (s *sessionTable) forget(id string) {
	s.mu.Lock()
	delete(s.m, id)
	s.mu.Unlock()
}

func (h *HTTP) upstreamFor(route *policy.Route) string {
	if route != nil && route.Upstream != "" {
		return route.Upstream
	}
	return h.Upstream
}

func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.init()
	route := routeFrom(r.Context())
	switch r.Method {
	case http.MethodPost:
		h.post(w, r, route)
	case http.MethodGet, http.MethodDelete:
		h.passthrough(w, r, route)
	default:
		w.Header().Set("Allow", "POST, GET, DELETE")
		writeError(w, r, http.StatusMethodNotAllowed, "route.method", "method not allowed")
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// endOnDrain closes an open stream (by cancelling its upstream request) when
// graceful shutdown begins. In-flight non-streaming requests are NOT cut off:
// they get the full drain timeout to finish.
func (h *HTTP) endOnDrain(cancel context.CancelFunc) (stop func()) {
	if h.Draining == nil {
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		select {
		case <-h.Draining:
			cancel()
		case <-done:
		}
	}()
	return func() { close(done) }
}

func (h *HTTP) newUpstreamRequest(ctx context.Context, method, url string, body []byte, in *http.Request) (*http.Request, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, err
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	} else if method == http.MethodGet {
		req.Header.Set("Accept", "text/event-stream")
	}
	// Forward only a fixed set of headers. The agent's Authorization header
	// is deliberately NOT forwarded: the proxy is the trust boundary.
	for _, k := range []string{"Mcp-Session-Id", "Mcp-Protocol-Version", "Last-Event-ID", RequestIDHeader} {
		if v := in.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	return req, nil
}

func (h *HTTP) post(w http.ResponseWriter, r *http.Request, route *policy.Route) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "size.request", "request body too large")
			return
		}
		writeError(w, r, http.StatusBadRequest, "malformed", "could not read request body")
		return
	}
	meta := ReqMeta{RequestID: RequestIDFrom(r.Context()), Route: route}
	v := h.Guard.InspectRequest(r.Context(), bearer(r), bytes.TrimSpace(body), meta)
	if !v.Forward {
		if v.Response != nil {
			writeJSON(w, http.StatusOK, v.Response)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
		return
	}
	session := r.Header.Get("Mcp-Session-Id")
	if !h.checkSession(w, r, v.Agent, session, route) {
		return
	}
	up := h.upstreamFor(route)
	if up == "" {
		writeError(w, r, http.StatusBadGateway, "upstream.none", "no upstream configured")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	req, err := h.newUpstreamRequest(ctx, http.MethodPost, up, body, r)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "upstream.bad", "bad upstream")
		return
	}
	if len(v.ID) > 0 && string(v.ID) != "null" {
		h.pending.Add(v.Agent, session, string(v.ID), v.IsList)
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "upstream.unavailable", "upstream unavailable")
		return
	}
	defer resp.Body.Close()
	h.relay(w, r, resp, cancel, route, v.Agent, session, up)
}

func (h *HTTP) checkSession(w http.ResponseWriter, r *http.Request, agent, session string, route *policy.Route) bool {
	if h.sessions.check(agent, session) {
		return true
	}
	e := h.Guard.httpEvent(r, agent, "session.binding", "session belongs to a different agent")
	e.Route = ""
	if route != nil {
		e.Route = route.Name
	}
	h.Guard.log(e)
	writeError(w, r, http.StatusForbidden, "session.binding", "session belongs to a different agent")
	return false
}

// passthrough handles GET (open the server-to-client stream) and DELETE.
func (h *HTTP) passthrough(w http.ResponseWriter, r *http.Request, route *policy.Route) {
	agent := agentFrom(r.Context())
	if agent == "" {
		writeError(w, r, http.StatusUnauthorized, "identity", "authentication required")
		return
	}
	session := r.Header.Get("Mcp-Session-Id")
	if !h.checkSession(w, r, agent, session, route) {
		return
	}
	up := h.upstreamFor(route)
	if up == "" {
		writeError(w, r, http.StatusBadGateway, "upstream.none", "no upstream configured")
		return
	}
	e := h.Guard.httpEvent(r, agent, "allow:route", "")
	e.Decision = "allow"
	e.Reason = ""
	h.Guard.log(e)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	req, err := h.newUpstreamRequest(ctx, r.Method, up, nil, r)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "upstream.bad", "bad upstream")
		return
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "upstream.unavailable", "upstream unavailable")
		return
	}
	defer resp.Body.Close()
	if r.Method == http.MethodDelete && resp.StatusCode < 300 {
		h.sessions.forget(session)
	}
	h.relay(w, r, resp, cancel, route, agent, session, up)
}

// relay sends the upstream response to the client through FilterServer.
func (h *HTTP) relay(w http.ResponseWriter, r *http.Request, resp *http.Response, cancel context.CancelFunc, route *policy.Route, agent, session, upstream string) {
	_, maxResp, maxEvent, _ := h.Guard.Policy.Limits()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		h.sessions.bind(agent, sid)
		w.Header().Set("Mcp-Session-Id", sid)
	}
	rid := RequestIDFrom(r.Context())
	sc := ServerContext{Agent: agent, Session: session, RequestID: rid, Route: route, Pending: h.pending}
	ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))

	switch ct {
	case "text/event-stream":
		defer h.endOnDrain(cancel)()
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Accel-Buffering", "no")
		w.WriteHeader(resp.StatusCode)
		rc := http.NewResponseController(w)
		flush := func() { _ = rc.Flush() }
		flush()
		err := filterSSE(w, flush, resp.Body, maxEvent, func(data []byte) []byte {
			out := h.Guard.FilterServer(sc, data)
			if out.Reply != nil {
				go h.sendReply(upstream, session, rid, out.Reply, route, agent)
			}
			return out.Forward
		})
		if errors.Is(err, ErrEventTooLarge) {
			h.Guard.sev(sc, Event{Decision: "deny", Rule: "size.event", Reason: "SSE event exceeds the size limit; stream closed"})
		}
	case "application/json":
		rb, err := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
		if err != nil {
			writeError(w, r, http.StatusBadGateway, "upstream.read", "could not read upstream response")
			return
		}
		if int64(len(rb)) > maxResp {
			h.Guard.sev(sc, Event{Decision: "deny", Rule: "size.response", Reason: "upstream response exceeds the size limit"})
			writeError(w, r, http.StatusBadGateway, "size.response", "upstream response too large")
			return
		}
		out := h.Guard.FilterServer(sc, bytes.TrimSpace(rb))
		if out.Reply != nil {
			go h.sendReply(upstream, session, rid, out.Reply, route, agent)
		}
		if out.Forward == nil {
			writeError(w, r, http.StatusBadGateway, "upstream.blocked", "upstream response blocked by policy")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out.Forward)
	default:
		// No content type is fine for an empty body (202 Accepted, DELETE).
		// Anything else is an unknown format and is not relayed.
		extra, _ := io.ReadAll(io.LimitReader(resp.Body, 1))
		if ct != "" || len(extra) > 0 {
			h.Guard.sev(sc, Event{Decision: "deny", Rule: "upstream.content_type", Reason: "unsupported upstream content type"})
			writeError(w, r, http.StatusBadGateway, "upstream.content_type", "unsupported upstream response")
			return
		}
		w.WriteHeader(resp.StatusCode)
	}
}

// sendReply delivers a JSON-RPC error to the server for a blocked
// server-initiated request, so the server stops waiting. Best effort.
func (h *HTTP) sendReply(upstream, session, rid string, reply []byte, route *policy.Route, agent string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstream, bytes.NewReader(reply))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	req.Header.Set(RequestIDHeader, rid)
	ev := Event{Dir: "c2s", Agent: agent, Method: "error-reply", Rule: "server_request.reply", RequestID: rid}
	if route != nil {
		ev.Route = route.Name
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		ev.Decision, ev.Note = "deny", "could not deliver error reply to server"
	} else {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		ev.Decision, ev.Note = "allow", "error reply sent to server for a blocked server-initiated request"
	}
	h.Guard.log(ev)
}
