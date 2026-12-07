package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/audit"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

func errRule(t *testing.T, body string) string {
	t.Helper()
	var m struct {
		Error struct {
			Data map[string]string `json:"data"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("not JSON: %q", body)
	}
	return m.Error.Data["rule"]
}

// ---- middleware pipeline ----

func TestChainOrder(t *testing.T) {
	var order []string
	mk := func(name string) Middleware {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name+">")
				next.ServeHTTP(w, r)
				order = append(order, "<"+name)
			})
		}
	}
	h := Chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { order = append(order, "handler") }),
		mk("a"), mk("b"), mk("c"))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if got := strings.Join(order, " "); got != "a> b> c> handler <c <b <a" {
		t.Fatalf("order: %s", got)
	}
}

func TestMiddlewareStopsEarly(t *testing.T) {
	// A request that fails an early stage never reaches later stages or the upstream.
	e := newEnv(t, envOpts{})
	resp, body := e.do("POST", "/mcp/docs", "", call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if resp.StatusCode != 401 || errRule(t, body) != "identity" {
		t.Fatalf("got %d %s", resp.StatusCode, body)
	}
	if len(e.rec.all()) != 0 {
		t.Fatal("unauthenticated request reached the upstream")
	}
}

func TestRecoverMiddleware(t *testing.T) {
	logs := &syncBuf{}
	h := Chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }),
		RequestID(), Recover(newJSONLogger(logs)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("panic details must not reach the client: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(logs.String(), "panic_recovered") {
		t.Fatal("panic not logged")
	}
}

// ---- request ids and structured logging ----

func TestRequestIDGeneratedPropagatedAndAudited(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	// generated when absent
	resp, _ := e.do("POST", "/mcp/docs", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	gen := resp.Header.Get("X-Request-ID")
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(gen) {
		t.Fatalf("generated id: %q", gen)
	}
	// client id is kept, forwarded upstream and written to the audit log
	resp, _ = e.do("POST", "/mcp/docs", tok, call(2, "read_file", `{"path":"/sandbox/a"}`), map[string]string{"X-Request-ID": "trace-abc.123"})
	if resp.Header.Get("X-Request-ID") != "trace-abc.123" {
		t.Fatalf("echo: %q", resp.Header.Get("X-Request-ID"))
	}
	up := e.rec.waitFor(t, func(r recReq) bool { return r.Header.Get("X-Request-ID") == "trace-abc.123" })
	if up.Header.Get("Authorization") != "" {
		t.Fatal("agent token must not be forwarded upstream")
	}
	found := false
	for _, ev := range e.auditEvents() {
		if ev["request_id"] == "trace-abc.123" && ev["route"] == "docs" {
			found = true
		}
	}
	if !found {
		t.Fatal("request id and route missing from audit events")
	}
	// malformed ids are replaced (log injection defense)
	resp, _ = e.do("POST", "/mcp/docs", tok, call(3, "read_file", `{"path":"/sandbox/a"}`), map[string]string{"X-Request-ID": "bad id\twith spaces"})
	if id := resp.Header.Get("X-Request-ID"); id == "bad id\twith spaces" || len(id) != 16 {
		t.Fatalf("malformed id kept: %q", id)
	}
	long := strings.Repeat("a", 65)
	resp, _ = e.do("POST", "/mcp/docs", tok, call(4, "read_file", `{"path":"/sandbox/a"}`), map[string]string{"X-Request-ID": long})
	if resp.Header.Get("X-Request-ID") == long {
		t.Fatal("over-long id kept")
	}
}

func TestStructuredAccessLog(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	e.do("POST", "/mcp/docs", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), map[string]string{"X-Request-ID": "req-1"})
	e.do("POST", "/mcp/nowhere", tok, "{}", map[string]string{"X-Request-ID": "req-2"})
	e.do("GET", "/healthz", "", "", map[string]string{"X-Request-ID": "req-3"})

	lines := map[string]map[string]any{}
	for _, l := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("log line is not JSON: %q", l)
		}
		if m["msg"] == "http_request" {
			lines[m["request_id"].(string)] = m
		}
	}
	r1 := lines["req-1"]
	if r1["status"] != float64(200) || r1["route"] != "docs" || r1["agent"] != "docs" || r1["method"] != "POST" ||
		r1["path"] != "/mcp/docs" || r1["level"] != "INFO" {
		t.Fatalf("req-1: %v", r1)
	}
	if _, ok := r1["duration_ms"].(float64); !ok {
		t.Fatalf("no duration: %v", r1)
	}
	if r2 := lines["req-2"]; r2["status"] != float64(404) || r2["level"] != "WARN" {
		t.Fatalf("req-2: %v", r2)
	}
	if r3 := lines["req-3"]; r3["level"] != "DEBUG" {
		t.Fatalf("health checks should log at debug: %v", r3)
	}
	if strings.Contains(e.logs.String(), tok) || strings.Contains(e.logs.String(), "/sandbox/a") {
		t.Fatal("logs must not contain tokens or request bodies")
	}
}

// ---- routes ----

func TestRouteMatching(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	if resp, body := e.do("POST", "/mcp/unknown", tok, "{}", nil); resp.StatusCode != 404 || errRule(t, body) != "route.not_found" {
		t.Fatalf("unknown path: %d %s", resp.StatusCode, body)
	}
	resp, body := e.do("GET", "/mcp/shared", tok, "", nil) // POST-only route
	if resp.StatusCode != 405 || resp.Header.Get("Allow") != "POST" || errRule(t, body) != "route.method" {
		t.Fatalf("method: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	if resp, _ := e.do("POST", "/", tok, "{}", nil); resp.StatusCode != 404 {
		t.Fatalf("root must not be a route: %d", resp.StatusCode)
	}
	if len(e.rec.all())+len(e.rec2.all()) != 0 {
		t.Fatal("unrouted requests reached an upstream")
	}
}

func TestMatchRouteMiddlewareRejectsUnnormalizedPath(t *testing.T) {
	p, _ := policy.Parse([]byte(envPolicy))
	h := Chain(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Fatal("must not be reached") }), RequestID(), MatchRoute(p))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/mcp/ops/../docs", nil))
	if rec.Code != 400 {
		t.Fatalf("got %d", rec.Code)
	}
}

func TestRouteAgentAuthorization(t *testing.T) {
	e := newEnv(t, envOpts{})
	// docs is not allowed on the ops-only route; "other" is on no route
	resp, body := e.do("POST", "/mcp/ops/x", e.token("docs"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if resp.StatusCode != 403 || errRule(t, body) != "route.agent" {
		t.Fatalf("docs on ops route: %d %s", resp.StatusCode, body)
	}
	resp, body = e.do("POST", "/mcp/docs", e.token("other"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if resp.StatusCode != 403 || errRule(t, body) != "route.agent" {
		t.Fatalf("other on docs route: %d %s", resp.StatusCode, body)
	}
	if !e.hasAudit("route.agent") {
		t.Fatal("route denial not audited")
	}
	if len(e.rec.all()) != 0 {
		t.Fatal("denied request reached upstream")
	}
}

func TestRouteUpstreamOverride(t *testing.T) {
	e := newEnv(t, envOpts{})
	resp, _ := e.do("POST", "/mcp/ops/anything", e.token("ops"), call(1, "read_file", `{}`), nil)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if len(e.rec2.all()) != 1 || len(e.rec.all()) != 0 {
		t.Fatalf("route should use its own upstream: default=%d override=%d", len(e.rec.all()), len(e.rec2.all()))
	}
}

func TestPerRouteToolPolicy(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	// write_file is allowed by the agent policy but not by the route
	_, body := e.do("POST", "/mcp/docs", tok, call(1, "write_file", `{}`), nil)
	if errRule(t, body) != "route.not_allowed" {
		t.Fatalf("want route.not_allowed: %s", body)
	}
	// the same call on a route without tool rules is allowed (agent policy permits it)
	if resp, body := e.do("POST", "/mcp/shared", tok, call(2, "write_file", `{}`), nil); resp.StatusCode != 200 || strings.Contains(body, `"error"`) {
		t.Fatalf("shared route: %d %s", resp.StatusCode, body)
	}
	// agent-level deny still applies on a permissive route
	_, body = e.do("POST", "/mcp/shared", tok, call(3, "run_shell", `{}`), nil)
	if errRule(t, body) != "deny_list" {
		t.Fatalf("agent deny must still win: %s", body)
	}
	// route-level approval hook: staging approved, prod declined
	_, body = e.do("POST", "/mcp/docs", tok, call(4, "deploy", `{"env":"staging"}`), nil)
	if strings.Contains(body, `"error"`) {
		t.Fatalf("approved deploy blocked: %s", body)
	}
	_, body = e.do("POST", "/mcp/docs", tok, call(5, "deploy", `{"env":"prod"}`), nil)
	if errRule(t, body) != "approval_denied" {
		t.Fatalf("prod deploy should be declined: %s", body)
	}
}

func TestToolsListFilteredByAgentAndRoute(t *testing.T) {
	e := newEnv(t, envOpts{})
	names := func(body string) []string {
		var m struct {
			Result struct {
				Tools []struct{ Name string } `json:"tools"`
			} `json:"result"`
		}
		_ = json.Unmarshal([]byte(body), &m)
		var out []string
		for _, t := range m.Result.Tools {
			out = append(out, t.Name)
		}
		return out
	}
	list := `{"jsonrpc":"2.0","id":9,"method":"tools/list"}`
	_, body := e.do("POST", "/mcp/docs", e.token("docs"), list, nil)
	if got := strings.Join(names(body), ","); got != "read_file,deploy" { // agent hides run_shell; route hides write_file
		t.Fatalf("docs on docs route: %s", got)
	}
	_, body = e.do("POST", "/mcp/shared", e.token("docs"), list, nil)
	if got := strings.Join(names(body), ","); got != "read_file,write_file,deploy" {
		t.Fatalf("docs on shared route: %s", got)
	}
}

// ---- authentication ----

func TestAuthentication(t *testing.T) {
	e := newEnv(t, envOpts{})
	body := call(1, "read_file", `{"path":"/sandbox/a"}`)
	for name, tok := range map[string]string{"missing": "", "garbage": "mgt1.x.y", "forged": forgedToken(t)} {
		resp, b := e.do("POST", "/mcp/docs", tok, body, nil)
		if resp.StatusCode != 401 || resp.Header.Get("WWW-Authenticate") == "" || errRule(t, b) != "identity" {
			t.Errorf("%s: %d %s", name, resp.StatusCode, b)
		}
	}
	if len(e.rec.all()) != 0 {
		t.Fatal("rejected requests reached upstream")
	}
	if strings.Contains(e.audit.String(), "mgt1.") {
		t.Fatal("tokens must never be written to the audit log")
	}
}

func forgedToken(t *testing.T) string {
	t.Helper()
	other := newEnv(t, envOpts{})
	return other.token("docs")
}

// ---- rate limiting ----

func TestRouteRateLimitShared(t *testing.T) {
	e := newEnv(t, envOpts{})
	do := func(agent string) *http.Response {
		resp, _ := e.do("POST", "/mcp/shared", e.token(agent), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
		return resp
	}
	if do("docs").StatusCode != 200 || do("ops").StatusCode != 200 {
		t.Fatal("first two calls (any agent) should pass")
	}
	resp := do("docs")
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("shared limit: %d retry-after=%q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if do("ops").StatusCode != 429 {
		t.Fatal("limit is shared across agents on this route")
	}
	if !e.hasAudit("route.rate_limit") {
		t.Fatal("rate-limit denial not audited")
	}
}

func TestRouteRateLimitPerAgent(t *testing.T) {
	e := newEnv(t, envOpts{})
	do := func(agent string) int {
		resp, _ := e.do("POST", "/mcp/peragent", e.token(agent), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
		return resp.StatusCode
	}
	for i, want := range []int{200, 200, 429} {
		if got := do("docs"); got != want {
			t.Fatalf("docs call %d: got %d want %d", i+1, got, want)
		}
	}
	if do("ops") != 200 {
		t.Fatal("ops has its own budget")
	}
	// the other route is unaffected
	if resp, _ := e.do("POST", "/mcp/docs", e.token("docs"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil); resp.StatusCode != 200 {
		t.Fatalf("other route affected: %d", resp.StatusCode)
	}
}

func TestAgentRateLimitStillApplies(t *testing.T) {
	pol := strings.Replace(envPolicy, "  docs:\n    allow:", "  docs:\n    rate_limit: {calls: 1, window_seconds: 60}\n    allow:", 1)
	e := newEnv(t, envOpts{policy: pol})
	tok := e.token("docs")
	_, b1 := e.do("POST", "/mcp/shared", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	_, b2 := e.do("POST", "/mcp/shared", tok, call(2, "read_file", `{"path":"/sandbox/a"}`), nil)
	if strings.Contains(b1, "error") || errRule(t, b2) != "rate_limit" {
		t.Fatalf("agent limit: %s / %s", b1, b2)
	}
}

// ---- size limits ----

func TestRequestSizeLimits(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	big := call(1, "read_file", `{"path":"/sandbox/`+strings.Repeat("a", 600)+`"}`)

	// route limit (512) via Content-Length
	if resp, body := e.do("POST", "/mcp/docs", tok, big, nil); resp.StatusCode != 413 || errRule(t, body) != "size.request" {
		t.Fatalf("route limit: %d %s", resp.StatusCode, body)
	}
	// the same body fits on a route that uses the global limit (2048)
	if resp, _ := e.do("POST", "/mcp/shared", tok, big, nil); resp.StatusCode != 200 {
		t.Fatalf("global limit should allow it: %d", resp.StatusCode)
	}
	// global limit
	huge := call(1, "read_file", `{"path":"/sandbox/`+strings.Repeat("a", 3000)+`"}`)
	if resp, _ := e.do("POST", "/mcp/shared", tok, huge, nil); resp.StatusCode != 413 {
		t.Fatalf("global limit: %d", resp.StatusCode)
	}
	// chunked body with no Content-Length is cut off as well
	req, _ := http.NewRequest("POST", e.ts.URL+"/mcp/docs", io.NopCloser(strings.NewReader(big)))
	req.ContentLength = -1
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatalf("chunked: %d", resp.StatusCode)
	}
	for _, r := range e.rec.all() {
		if len(r.Body) > 2048 {
			t.Fatal("oversized body reached upstream")
		}
	}
}

// ---- health and readiness ----

func TestHealthAndReadiness(t *testing.T) {
	e := newEnv(t, envOpts{})
	if resp, body := e.do("GET", "/healthz", "", "", nil); resp.StatusCode != 200 || !strings.Contains(body, `"ok"`) {
		t.Fatalf("healthz: %d %s", resp.StatusCode, body)
	}
	resp, body := e.do("GET", "/readyz", "", "", nil)
	if resp.StatusCode != 200 || !strings.Contains(body, `"upstream:docs"`) || !strings.Contains(body, `"ok"`) {
		t.Fatalf("readyz: %d %s", resp.StatusCode, body)
	}
	if strings.Contains(body, e.upstream.URL) {
		t.Fatal("readyz must not reveal upstream addresses")
	}
	// upstream goes away -> not ready, but still alive
	e.upstream.Close()
	resp, body = e.do("GET", "/readyz", "", "", nil)
	if resp.StatusCode != 503 || !strings.Contains(body, "unreachable") || !strings.Contains(body, "not_ready") {
		t.Fatalf("readyz with dead upstream: %d %s", resp.StatusCode, body)
	}
	if resp, _ := e.do("GET", "/healthz", "", "", nil); resp.StatusCode != 200 {
		t.Fatal("liveness must not depend on the upstream")
	}
	// draining -> 503
	e.srv.draining.Store(true)
	if resp, body := e.do("GET", "/readyz", "", "", nil); resp.StatusCode != 503 || !strings.Contains(body, "draining") {
		t.Fatalf("draining: %d %s", resp.StatusCode, body)
	}
}

func TestReadinessCaching(t *testing.T) {
	e := newEnv(t, envOpts{cfg: func(c *ServerConfig) { c.ReadyCacheTTL = time.Minute }})
	if resp, _ := e.do("GET", "/readyz", "", "", nil); resp.StatusCode != 200 {
		t.Fatal("expected ready")
	}
	e.upstream.Close()
	if resp, _ := e.do("GET", "/readyz", "", "", nil); resp.StatusCode != 200 {
		t.Fatal("probe result should be cached within the TTL")
	}
}

// ---- audit chain stays intact ----

func TestAuditChainIntactAfterHTTPTraffic(t *testing.T) {
	e := newEnv(t, envOpts{})
	tok := e.token("docs")
	e.do("POST", "/mcp/docs", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	e.do("POST", "/mcp/docs", tok, call(2, "read_file", `{"path":"/etc/shadow"}`), nil)
	e.do("POST", "/mcp/docs", "", call(3, "read_file", `{}`), nil)
	e.do("POST", "/mcp/ops/x", tok, call(4, "read_file", `{}`), nil)
	e.do("POST", "/mcp/docs", tok, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`, nil)
	res, err := audit.Verify(strings.NewReader(e.audit.String()))
	if err != nil || !res.OK || res.Entries < 6 {
		t.Fatalf("audit verify: %+v %v", res, err)
	}
	if strings.Contains(e.audit.String(), "/etc/shadow") {
		t.Fatal("raw argument values must stay out of the audit log")
	}
}

// ---- upstream hardening ----

func TestUpstreamHardening(t *testing.T) {
	var mode string
	rec := &upstreamRec{}
	e := newEnv(t, envOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
		body := rec.add(r)
		switch mode {
		case "redirect":
			http.Redirect(w, r, "http://127.0.0.1:1/elsewhere", http.StatusFound)
		case "huge":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"pad":"`+strings.Repeat("x", 9000)+`"}}`)
		case "html":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html>hi</html>")
		case "malformed-list":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"notTools":[]}}`)
		case "batch":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `[{"jsonrpc":"2.0","id":1,"result":{}}]`)
		case "wrong-id":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"jsonrpc":"2.0","id":777,"result":{"forged":true}}`)
		case "empty202":
			w.WriteHeader(http.StatusAccepted)
		}
		_ = body
	}})
	tok := e.token("docs")
	for _, c := range []struct {
		mode, req string
		status    int
		rule      string
	}{
		{"huge", call(1, "read_file", `{"path":"/sandbox/a"}`), 502, "size.response"},
		{"html", call(1, "read_file", `{"path":"/sandbox/a"}`), 502, "upstream.content_type"},
		{"malformed-list", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, 502, "upstream.blocked"},
		{"batch", call(1, "read_file", `{"path":"/sandbox/a"}`), 502, "upstream.blocked"},
		{"wrong-id", call(1, "read_file", `{"path":"/sandbox/a"}`), 502, "upstream.blocked"},
	} {
		mode = c.mode
		resp, body := e.do("POST", "/mcp/docs", tok, c.req, nil)
		if resp.StatusCode != c.status || errRule(t, body) != c.rule {
			t.Errorf("%s: %d %s", c.mode, resp.StatusCode, body)
		}
	}
	// redirects are not followed
	mode = "redirect"
	resp, _ := e.do("POST", "/mcp/docs", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if resp.StatusCode != 302 && resp.StatusCode != 502 {
		t.Fatalf("redirect: %d", resp.StatusCode)
	}
	if resp.Header.Get("Location") != "" {
		t.Fatal("upstream Location header must not be relayed")
	}
	// notifications get a bare 202
	mode = "empty202"
	resp, _ = e.do("POST", "/mcp/docs", tok, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if resp.StatusCode != 202 {
		t.Fatalf("notification: %d", resp.StatusCode)
	}
	// upstream down
	e.upstream.Close()
	resp, body := e.do("POST", "/mcp/docs", tok, call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if resp.StatusCode != 502 || errRule(t, body) != "upstream.unavailable" {
		t.Fatalf("down: %d %s", resp.StatusCode, body)
	}
}

func TestSessionBinding(t *testing.T) {
	e := newEnv(t, envOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "sess-1")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+rpcID(string(body))+`,"result":{}}`)
	}})
	init := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	resp, _ := e.do("POST", "/mcp/shared", e.token("docs"), init, nil)
	if resp.Header.Get("Mcp-Session-Id") != "sess-1" {
		t.Fatalf("session id not relayed: %v", resp.Header)
	}
	hdr := map[string]string{"Mcp-Session-Id": "sess-1"}
	if resp, _ := e.do("POST", "/mcp/docs", e.token("docs"), call(2, "read_file", `{"path":"/sandbox/a"}`), hdr); resp.StatusCode != 200 {
		t.Fatalf("owner: %d", resp.StatusCode)
	}
	resp, body := e.do("POST", "/mcp/docs", e.token("ops"), call(3, "read_file", `{}`), hdr)
	if resp.StatusCode != 403 || errRule(t, body) != "session.binding" {
		t.Fatalf("other agent on someone else's session: %d %s", resp.StatusCode, body)
	}
	if !e.hasAudit("session.binding") {
		t.Fatal("session hijack attempt not audited")
	}
}

// ---- SSE, server-initiated messages and streams ----

func sseHandler(rec *upstreamRec, events func(id string) []string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := rec.add(r)
		if r.Method == "POST" && !strings.Contains(body, `"method"`) { // a client reply: just acknowledge
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Mcp-Session-Id", "sse-1")
		w.WriteHeader(200)
		for _, ev := range events(rpcID(body)) {
			io.WriteString(w, ev)
		}
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
	}
}

func TestSSEResponseIsFilteredAndServerRequestsAreEnforced(t *testing.T) {
	rec := &upstreamRec{}
	e := newEnv(t, envOpts{upstream: sseHandler(rec, func(id string) []string {
		return []string{
			": hidden comment with instructions\n\n",
			`event: message` + "\n" + `id: 7` + "\n" + `data: {"jsonrpc":"2.0","method":"notifications/progress","params":{"p":1}}` + "\n\n",
			`data: {"jsonrpc":"2.0","id":901,"method":"sampling/createMessage","params":{"messages":[]}}` + "\n\n",
			`data: {"jsonrpc":"2.0","id":902,"method":"roots/list"}` + "\n\n",
			`data: {"jsonrpc":"2.0","id":4242,"result":{"forged":"unsolicited"}}` + "\n\n",
			`event: bad name!` + "\n" + `data: {"jsonrpc":"2.0","method":"notifications/x"}` + "\n\n",
			`data: not json at all` + "\n\n",
			`data: {"jsonrpc":"2.0","id":` + id + `,"result":{"tools":` + testToolsJSON + `}}` + "\n\n",
		}
	})})
	tok := e.token("docs")
	resp, body := e.do("POST", "/mcp/docs", tok, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`, nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status/content-type: %d %v", resp.StatusCode, resp.Header)
	}
	// tools/list in the stream is filtered for this agent and route
	if !strings.Contains(body, `"read_file"`) || strings.Contains(body, `run_shell`) || strings.Contains(body, `write_file`) {
		t.Fatalf("tools/list in SSE not filtered:\n%s", body)
	}
	// allowed notification and roots/list pass; ids and event names kept
	if !strings.Contains(body, "notifications/progress") || !strings.Contains(body, "id: 7") || !strings.Contains(body, "event: message") {
		t.Fatalf("allowed notification lost:\n%s", body)
	}
	if !strings.Contains(body, `"roots/list"`) {
		t.Fatalf("allowed server request lost:\n%s", body)
	}
	// blocked: sampling request, unsolicited response, odd event name, non-JSON, comment text
	for _, bad := range []string{"sampling/createMessage", "unsolicited", "notifications/x", "not json", "hidden comment"} {
		if strings.Contains(body, bad) {
			t.Fatalf("%q should not be relayed:\n%s", bad, body)
		}
	}
	if !strings.Contains(body, ": keepalive") {
		t.Fatalf("comments should be replaced by a fixed keepalive:\n%s", body)
	}
	// the server gets a JSON-RPC error for the blocked sampling request (id 901)
	r := rec.waitFor(t, func(r recReq) bool {
		return r.Method == "POST" && strings.Contains(r.Body, `"id":901`) && strings.Contains(r.Body, `"error"`)
	})
	if r.Header.Get("Mcp-Session-Id") != "" && r.Header.Get("Authorization") != "" {
		t.Fatal("error reply must not carry the agent token")
	}
	for _, rule := range []string{"server_request.not_allowed", "unsolicited_response", "server_request.reply"} {
		deadline := time.Now().Add(2 * time.Second)
		for !e.hasAudit(rule) && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if !e.hasAudit(rule) {
			t.Errorf("audit missing %s", rule)
		}
	}
	if res, _ := audit.Verify(strings.NewReader(e.audit.String())); !res.OK {
		t.Fatalf("audit chain broken: %+v", res)
	}
}

func TestSSEEventTooLargeClosesStream(t *testing.T) {
	rec := &upstreamRec{}
	e := newEnv(t, envOpts{upstream: sseHandler(rec, func(id string) []string {
		return []string{
			`data: {"jsonrpc":"2.0","method":"notifications/ok"}` + "\n\n",
			`data: {"jsonrpc":"2.0","method":"notifications/big","params":{"p":"` + strings.Repeat("x", 6000) + `"}}` + "\n\n",
			`data: {"jsonrpc":"2.0","method":"notifications/after"}` + "\n\n",
		}
	})})
	_, body := e.do("POST", "/mcp/shared", e.token("docs"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if !strings.Contains(body, "notifications/ok") || strings.Contains(body, "notifications/big") || strings.Contains(body, "notifications/after") {
		t.Fatalf("stream should stop at the oversized event:\n%s", body)
	}
	if !e.hasAudit("size.event") {
		t.Fatal("oversized event not audited")
	}
}

func TestGETStream(t *testing.T) {
	rec := &upstreamRec{}
	e := newEnv(t, envOpts{upstream: sseHandler(rec, func(string) []string {
		return []string{
			"retry: 3000\n\n",
			`id: 12` + "\n" + `data: {"jsonrpc":"2.0","method":"notifications/tools/list_changed"}` + "\n\n",
			`data: {"jsonrpc":"2.0","id":55,"method":"elicitation/create","params":{}}` + "\n\n",
		}
	})})
	hdr := map[string]string{"Mcp-Session-Id": "sse-1", "Last-Event-ID": "11", "Accept": "text/event-stream"}
	resp, body := e.do("GET", "/mcp/docs", e.token("docs"), "", hdr)
	if resp.StatusCode != 200 || !strings.Contains(body, "list_changed") || !strings.Contains(body, "retry: 3000") || !strings.Contains(body, "id: 12") {
		t.Fatalf("stream: %d\n%s", resp.StatusCode, body)
	}
	if strings.Contains(body, "elicitation/create") {
		t.Fatal("server-initiated elicitation must be blocked by default")
	}
	up := rec.waitFor(t, func(r recReq) bool { return r.Method == "GET" })
	if up.Header.Get("Last-Event-ID") != "11" || up.Header.Get("Authorization") != "" || up.Header.Get("Mcp-Session-Id") != "sse-1" {
		t.Fatalf("upstream headers: %v", up.Header)
	}
	// GET needs a valid token and a route that allows GET
	if resp, _ := e.do("GET", "/mcp/docs", "", "", nil); resp.StatusCode != 401 {
		t.Fatalf("unauthenticated GET: %d", resp.StatusCode)
	}
	if resp, _ := e.do("GET", "/mcp/shared", e.token("docs"), "", nil); resp.StatusCode != 405 {
		t.Fatalf("GET on POST-only route: %d", resp.StatusCode)
	}
	// DELETE ends the session and is forwarded
	if resp, _ := e.do("DELETE", "/mcp/docs", e.token("docs"), "", map[string]string{"Mcp-Session-Id": "sse-1"}); resp.StatusCode != 200 && resp.StatusCode != 202 {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	rec.waitFor(t, func(r recReq) bool { return r.Method == "DELETE" })
}

func TestServerRequestPolicyOverrideOnRoute(t *testing.T) {
	// A route may explicitly allow sampling; others keep the global default.
	pol := strings.Replace(envPolicy, "    - name: shared\n      path: /mcp/shared\n", "    - name: shared\n      path: /mcp/shared\n      server_requests: {allow: [\"sampling/*\"]}\n", 1)
	rec := &upstreamRec{}
	e := newEnv(t, envOpts{policy: pol, upstream: sseHandler(rec, func(string) []string {
		return []string{`data: {"jsonrpc":"2.0","id":31,"method":"sampling/createMessage","params":{}}` + "\n\n"}
	})})
	_, shared := e.do("POST", "/mcp/shared", e.token("docs"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	_, docs := e.do("POST", "/mcp/peragent", e.token("docs"), call(1, "read_file", `{"path":"/sandbox/a"}`), nil)
	if !strings.Contains(shared, "sampling/createMessage") || strings.Contains(docs, "sampling/createMessage") {
		t.Fatalf("shared:\n%s\npeagent:\n%s", shared, docs)
	}
}

// ---- graceful shutdown ----

func runServer(t *testing.T, e *testEnv, cfg func(*ServerConfig)) (addr string, cancel context.CancelFunc, done chan error) {
	t.Helper()
	ln := listenLocal(t)
	c := ServerConfig{Guard: e.guard, Upstream: e.upstream.URL, Listener: ln, Logger: newJSONLogger(e.logs), DrainTimeout: 3 * time.Second}
	if cfg != nil {
		cfg(&c)
	}
	srv, err := NewServer(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done = make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	t.Cleanup(cancel)
	return ln.Addr().String(), cancel, done
}

func TestGracefulShutdownDrainsInflightRequests(t *testing.T) {
	started := make(chan struct{})
	e := newEnv(t, envOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		close(started)
		time.Sleep(400 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"jsonrpc":"2.0","id":`+rpcID(string(body))+`,"result":{"done":true}}`)
	}})
	addr, cancel, done := runServer(t, e, nil)

	type result struct {
		status int
		body   string
		err    error
	}
	res := make(chan result, 1)
	go func() {
		req, _ := http.NewRequest("POST", "http://"+addr+"/mcp/shared", strings.NewReader(call(1, "read_file", `{"path":"/sandbox/a"}`)))
		req.Header.Set("Authorization", "Bearer "+e.token("docs"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			res <- result{err: err}
			return
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		res <- result{resp.StatusCode, string(b), nil}
	}()
	<-started
	cancel() // SIGTERM equivalent

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown did not finish")
	}
	r := <-res
	if r.err != nil || r.status != 200 || !strings.Contains(r.body, `"done":true`) {
		t.Fatalf("in-flight request was not drained: %+v", r)
	}
	if _, err := http.Get("http://" + addr + "/healthz"); err == nil {
		t.Fatal("server still accepting connections after shutdown")
	}
	logs := e.logs.String()
	if !strings.Contains(logs, "shutdown_started") || !strings.Contains(logs, "shutdown_complete") {
		t.Fatalf("shutdown not logged:\n%s", logs)
	}
}

func TestDrainTimeoutExceeded(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{}, 1)
	e := newEnv(t, envOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
		started <- struct{}{}
		<-release
	}})
	defer close(release)
	addr, cancel, done := runServer(t, e, func(c *ServerConfig) { c.DrainTimeout = 150 * time.Millisecond })
	go func() {
		req, _ := http.NewRequest("POST", "http://"+addr+"/mcp/shared", strings.NewReader(call(1, "read_file", `{"path":"/sandbox/a"}`)))
		req.Header.Set("Authorization", "Bearer "+e.token("docs"))
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "drain timeout") {
			t.Fatalf("want drain timeout error, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return after the drain timeout")
	}
}

func TestShutdownEndsOpenStreams(t *testing.T) {
	opened := make(chan struct{}, 1)
	e := newEnv(t, envOpts{upstream: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, `data: {"jsonrpc":"2.0","method":"notifications/hello"}`+"\n\n")
		w.(http.Flusher).Flush()
		opened <- struct{}{}
		<-r.Context().Done() // a stream that never ends on its own
	}})
	addr, cancel, done := runServer(t, e, func(c *ServerConfig) { c.DrainTimeout = 5 * time.Second })
	req, _ := http.NewRequest("GET", "http://"+addr+"/mcp/docs", nil)
	req.Header.Set("Authorization", "Bearer "+e.token("docs"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	line, _ := bufio.NewReader(resp.Body).ReadString('\n')
	if !strings.Contains(line, "notifications/hello") {
		t.Fatalf("first event: %q", line)
	}
	<-opened
	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("open stream blocked the drain")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("stream should be closed promptly when draining starts")
	}
}
