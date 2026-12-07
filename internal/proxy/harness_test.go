package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/approval"
	"github.com/phnoniusa-sudo/mcp-guard/internal/audit"
	"github.com/phnoniusa-sudo/mcp-guard/internal/identity"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

// syncBuf is a goroutine-safe buffer for log capture.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }
func (s *syncBuf) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.b.Bytes()...)
}

// upstreamRec records what the fake upstream received.
type upstreamRec struct {
	mu   sync.Mutex
	reqs []recReq
}

type recReq struct {
	Method string
	Header http.Header
	Body   string
}

func (u *upstreamRec) add(r *http.Request) string {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reqs = append(u.reqs, recReq{r.Method, r.Header.Clone(), string(b)})
	return string(b)
}

func (u *upstreamRec) all() []recReq {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]recReq(nil), u.reqs...)
}

func (u *upstreamRec) waitFor(t *testing.T, pred func(recReq) bool) recReq {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range u.all() {
			if pred(r) {
				return r
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("upstream never received the expected request")
	return recReq{}
}

const testToolsJSON = `[{"name":"read_file"},{"name":"write_file"},{"name":"run_shell"},{"name":"deploy"}]`

// rpcID extracts the JSON id (as raw JSON) from a request body.
func rpcID(body string) string {
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &m)
	if len(m.ID) == 0 {
		return "null"
	}
	return string(m.ID)
}

// jsonUpstream answers tools/list with all tools and everything else with an
// echo result, as application/json.
func jsonUpstream(rec *upstreamRec) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body := rec.add(r)
		var m struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal([]byte(body), &m)
		res := `{"ok":true}`
		if m.Method == "tools/list" {
			res = `{"tools":` + testToolsJSON + `}`
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, rpcID(body), res)
	}
}

type testEnv struct {
	t         *testing.T
	srv       *Server
	ts        *httptest.Server
	guard     *Guard
	priv      ed25519.PrivateKey
	audit     *syncBuf
	logs      *syncBuf
	upstream  *httptest.Server
	rec       *upstreamRec
	upstream2 *httptest.Server
	rec2      *upstreamRec
}

func (e *testEnv) token(agent string) string {
	tok, err := identity.Issue(e.priv, agent, time.Minute, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

const envPolicy = `
version: 1
default_decision: deny
server_requests:
  allow: [ping, roots/list]
agents:
  docs:
    allow:
      - tool: read_file
        args: {path: {required: true, path_prefixes: ["/sandbox"]}}
      - tool: write_file
      - tool: deploy
    deny: [run_shell]
  ops:
    allow:
      - tool: read_file
      - tool: run_shell
  other:
    allow:
      - tool: read_file
http:
  max_body_bytes: 2048
  max_event_bytes: 4096
  max_response_bytes: 8192
  routes:
    - name: docs
      path: /mcp/docs
      methods: [POST, GET, DELETE]
      agents: [docs, ops]
      max_body_bytes: 512
      tools:
        allow: [read_file, deploy, run_shell]
        require_approval: [deploy]
    - name: shared
      path: /mcp/shared
      agents: [docs, ops]
      rate_limit: {calls: 2, window_seconds: 60}
    - name: peragent
      path: /mcp/peragent
      agents: [docs, ops]
      rate_limit: {calls: 2, window_seconds: 60, per_agent: true}
    - name: opsonly
      path: /mcp/ops/*
      agents: [ops]
      upstream: UPSTREAM2
`

type envOpts struct {
	policy   string
	upstream http.HandlerFunc
	cfg      func(*ServerConfig)
}

func newEnv(t *testing.T, o envOpts) *testEnv {
	t.Helper()
	e := &testEnv{t: t, audit: &syncBuf{}, logs: &syncBuf{}, rec: &upstreamRec{}, rec2: &upstreamRec{}}
	h := o.upstream
	if h == nil {
		h = jsonUpstream(e.rec)
	}
	e.upstream = httptest.NewServer(h)
	t.Cleanup(e.upstream.Close)
	e.upstream2 = httptest.NewServer(jsonUpstream(e.rec2))
	t.Cleanup(e.upstream2.Close)

	src := o.policy
	if src == "" {
		src = envPolicy
	}
	src = strings.ReplaceAll(src, "UPSTREAM2", e.upstream2.URL)
	p, err := policy.Parse([]byte(src))
	if err != nil {
		t.Fatalf("policy: %v", err)
	}
	pub, priv, _ := identity.GenerateKey()
	e.priv = priv
	e.guard = &Guard{Policy: p, Limiter: policy.NewLimiter(nil), PubKey: pub, Log: audit.New(e.audit),
		Approver: envApprover{}}
	cfg := ServerConfig{Guard: e.guard, Upstream: e.upstream.URL, Logger: newJSONLogger(e.logs), ReadyCacheTTL: -1}
	if o.cfg != nil {
		o.cfg(&cfg)
	}
	e.srv, err = NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	e.ts = httptest.NewServer(e.srv.Handler())
	t.Cleanup(e.ts.Close)
	return e
}

// envApprover approves calls whose "env" argument is "staging".
type envApprover struct{}

func (envApprover) Approve(_ context.Context, r approval.Request) (bool, string) {
	return r.Args["env"] == "staging", "test approver"
}

func call(id int, tool, args string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":%s}}`, id, tool, args)
}

// do sends a request through the test server.
func (e *testEnv) do(method, path, token, body string, hdr map[string]string) (*http.Response, string) {
	e.t.Helper()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func (e *testEnv) auditEvents() []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(e.audit.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(l), &m)
		out = append(out, m["event"].(map[string]any))
	}
	return out
}

func (e *testEnv) hasAudit(rule string) bool {
	for _, ev := range e.auditEvents() {
		if ev["rule"] == rule {
			return true
		}
	}
	return false
}

func newJSONLogger(w io.Writer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: slog.LevelDebug}))
}
