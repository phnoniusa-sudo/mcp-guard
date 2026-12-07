package proxy

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/identity"
	"github.com/phnoniusa-sudo/mcp-guard/internal/jsonrpc"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

// Middleware wraps an http.Handler. Middlewares are composed with Chain.
type Middleware func(http.Handler) http.Handler

// Chain applies middlewares so that the first one is the outermost: the
// request passes through mws[0], mws[1], ... and then h; the response comes
// back in the reverse order.
func Chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

type ctxKey int

const (
	infoKey ctxKey = iota
	routeKey
	agentKey
)

// RequestIDHeader is propagated from the client (when valid), to the
// upstream server, into audit events and into every log line.
const RequestIDHeader = "X-Request-ID"

// reqInfo is shared between the outer logging middleware and inner ones, so
// the access log can report the route and agent decided further in.
type reqInfo struct {
	ID    string
	Route string
	Agent string
}

var validRequestID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,64}$`)

// RequestIDFrom returns the request id of ctx ("" outside the pipeline).
func RequestIDFrom(ctx context.Context) string {
	if i, ok := ctx.Value(infoKey).(*reqInfo); ok {
		return i.ID
	}
	return ""
}

func routeFrom(ctx context.Context) *policy.Route {
	r, _ := ctx.Value(routeKey).(*policy.Route)
	return r
}

func agentFrom(ctx context.Context) string {
	a, _ := ctx.Value(agentKey).(string)
	return a
}

func infoFrom(ctx context.Context) *reqInfo {
	if i, ok := ctx.Value(infoKey).(*reqInfo); ok {
		return i
	}
	return &reqInfo{}
}

// statusWriter records the status code and body size for the access log.
type statusWriter struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

// Unwrap lets http.ResponseController reach the real writer (Flush etc.).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// RequestID accepts a well-formed X-Request-ID from the client or generates
// one, echoes it on the response and makes it available to later stages.
// Malformed ids (too long, odd characters) are replaced, which also stops
// log injection through the header.
func RequestID() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id := r.Header.Get(RequestIDHeader)
			if !validRequestID.MatchString(id) {
				b := make([]byte, 8)
				_, _ = rand.Read(b)
				id = hex.EncodeToString(b)
			}
			r.Header.Set(RequestIDHeader, id)
			w.Header().Set(RequestIDHeader, id)
			ctx := context.WithValue(r.Context(), infoKey, &reqInfo{ID: id})
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// Recover turns a panic in a later stage into a logged 500.
func Recover(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if v := recover(); v != nil {
					if v == http.ErrAbortHandler {
						panic(v)
					}
					log.LogAttrs(r.Context(), slog.LevelError, "panic_recovered",
						slog.String("request_id", RequestIDFrom(r.Context())),
						slog.Any("panic", v))
					writeError(w, r, http.StatusInternalServerError, "internal", "internal error")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// AccessLog writes one structured JSON log line per request. It never logs
// the Authorization header, the query string, or request bodies.
func AccessLog(log *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			sw := &statusWriter{ResponseWriter: w}
			next.ServeHTTP(sw, r)
			if sw.status == 0 {
				sw.status = http.StatusOK
			}
			info := infoFrom(r.Context())
			level := slog.LevelInfo
			switch {
			case sw.status >= 500:
				level = slog.LevelError
			case sw.status >= 400:
				level = slog.LevelWarn
			case r.URL.Path == "/healthz" || r.URL.Path == "/readyz":
				level = slog.LevelDebug
			}
			host, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				host = r.RemoteAddr
			}
			log.LogAttrs(r.Context(), level, "http_request",
				slog.String("request_id", info.ID),
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.String("route", info.Route),
				slog.String("agent", info.Agent),
				slog.Int("status", sw.status),
				slog.Int64("bytes", sw.bytes),
				slog.Float64("duration_ms", float64(time.Since(start).Microseconds())/1000),
				slog.String("remote", host))
		})
	}
}

// writeError sends a JSON-RPC style error body with an HTTP status.
func writeError(w http.ResponseWriter, r *http.Request, status int, rule, msg string) {
	m := jsonrpc.ErrorResponse(nil, jsonrpc.CodePolicyDenied, "blocked by mcp-guard: "+msg,
		map[string]string{"rule": rule, "request_id": RequestIDFrom(r.Context())})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(m)
}

// MatchRoute resolves the route for the request path and method. Unknown
// paths are 404 and wrong methods 405: deny by default.
func MatchRoute(p *policy.Policy) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != cleanPath(r.URL.Path) {
				writeError(w, r, http.StatusBadRequest, "route.path", "path is not normalized")
				return
			}
			route, res := p.MatchRoute(r.URL.Path, r.Method)
			switch res {
			case policy.NoRoute:
				writeError(w, r, http.StatusNotFound, "route.not_found", "no route for this path")
				return
			case policy.MethodNotAllowed:
				w.Header().Set("Allow", strings.Join(route.Methods, ", "))
				writeError(w, r, http.StatusMethodNotAllowed, "route.method", "method not allowed on this route")
				return
			}
			infoFrom(r.Context()).Route = route.Name
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), routeKey, route)))
		})
	}
}

func cleanPath(p string) string {
	if p == "" {
		return "/"
	}
	return path.Clean(p)
}

// LimitBody enforces the request size limit (route limit, else global).
// Oversized bodies get 413 whether they announce a Content-Length or are
// streamed in chunks.
func LimitBody(p *policy.Policy) Middleware {
	global, _, _, _ := p.Limits()
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			limit := routeFrom(r.Context()).BodyLimitOr(global)
			if r.ContentLength > limit {
				w.Header().Set("Connection", "close")
				writeError(w, r, http.StatusRequestEntityTooLarge, "size.request", "request body too large")
				return
			}
			if r.Method == http.MethodPost {
				// Bound how long a client may take to send the body (slow-body DoS).
				// A server-wide ReadTimeout is avoided because it would also
				// constrain long-lived SSE responses.
				_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(30 * time.Second))
			}
			r.Body = http.MaxBytesReader(w, r.Body, limit)
			next.ServeHTTP(w, r)
		})
	}
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (g *Guard) httpEvent(r *http.Request, agent, rule, reason string) Event {
	e := Event{Dir: "c2s", Agent: agent, Method: "http:" + r.Method, Decision: "deny", Rule: rule, Reason: reason,
		RequestID: RequestIDFrom(r.Context())}
	if rt := routeFrom(r.Context()); rt != nil {
		e.Route = rt.Name
	}
	return e
}

// Authenticate verifies the signed bearer token and records the agent
// identity. Failures are audited and answered with 401.
func Authenticate(g *Guard) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, err := identity.Verify(g.PubKey, bearer(r), g.now())
			if err != nil {
				g.log(g.httpEvent(r, "", "identity", "agent identity rejected: "+err.Error()))
				w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-guard"`)
				writeError(w, r, http.StatusUnauthorized, "identity", "agent identity rejected")
				return
			}
			infoFrom(r.Context()).Agent = claims.Sub
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), agentKey, claims.Sub)))
		})
	}
}

// AuthorizeRoute checks that the authenticated agent may use the route.
func AuthorizeRoute(g *Guard) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			agent, route := agentFrom(r.Context()), routeFrom(r.Context())
			if route != nil && !route.AllowsAgent(agent) {
				g.log(g.httpEvent(r, agent, "route.agent", "agent is not allowed on route "+route.Name))
				writeError(w, r, http.StatusForbidden, "route.agent", "agent is not allowed on this route")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimitRoute applies the route's rate limit (shared, or per agent).
func RateLimitRoute(g *Guard) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			route := routeFrom(r.Context())
			if route != nil && route.RateLimit != nil && g.Limiter != nil {
				rl := route.RateLimit
				key := "route\x00" + route.Name
				if rl.PerAgent {
					key += "\x00" + agentFrom(r.Context())
				}
				if ok, retry := g.Limiter.AllowKey(key, rl.Calls, time.Duration(rl.WindowSeconds)*time.Second); !ok {
					secs := int(retry.Seconds()) + 1
					w.Header().Set("Retry-After", strconv.Itoa(secs))
					g.log(g.httpEvent(r, agentFrom(r.Context()), "route.rate_limit",
						"route rate limit exceeded on "+route.Name))
					writeError(w, r, http.StatusTooManyRequests, "route.rate_limit", "route rate limit exceeded")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}
