package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/approval"
	"github.com/phnoniusa-sudo/mcp-guard/internal/audit"
	"github.com/phnoniusa-sudo/mcp-guard/internal/identity"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

const pol = `
version: 1
default_decision: deny
agents:
  docs:
    allow:
      - tool: read_file
        args:
          path: {required: true, path_prefixes: ["/sandbox"]}
      - tool: deploy
    deny: [run_shell]
    require_approval: [deploy]
`

type approveIf string

func (a approveIf) Approve(_ context.Context, r approval.Request) (bool, string) {
	return r.Args["env"] == string(a), "test approver"
}

func newGuard(t *testing.T) (*Guard, string, *bytes.Buffer) {
	t.Helper()
	p, err := policy.Parse([]byte(pol))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, _ := identity.GenerateKey()
	tok, _ := identity.Issue(priv, "docs", time.Minute, time.Now())
	var logBuf bytes.Buffer
	g := &Guard{Policy: p, Limiter: policy.NewLimiter(nil), PubKey: pub, Approver: approveIf("staging"), Log: audit.New(&logBuf)}
	return g, tok, &logBuf
}

// fakeServer answers tools/list with three tools and echoes tools/call.
func fakeServer(in io.Reader, out io.Writer) {
	sc := bufio.NewScanner(in)
	for sc.Scan() {
		var m map[string]any
		_ = json.Unmarshal(sc.Bytes(), &m)
		var res any = map[string]any{"ok": true, "method": m["method"]}
		if m["method"] == "tools/list" {
			res = map[string]any{"tools": []map[string]any{{"name": "read_file"}, {"name": "run_shell"}, {"name": "deploy"}}}
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": m["id"], "result": res})
		_, _ = out.Write(append(b, '\n'))
	}
}

func runStdio(t *testing.T, g *Guard, tok string, lines ...string) []map[string]any {
	t.Helper()
	sr, sw := io.Pipe() // proxy -> server
	cr, cw := io.Pipe() // server -> proxy
	go func() { fakeServer(sr, cw); cw.Close() }()
	var out bytes.Buffer
	s := &Stdio{Guard: g, Token: tok}
	if err := s.Run(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out, sw, cr); err != nil {
		t.Fatal(err)
	}
	var msgs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad output line %q", l)
		}
		msgs = append(msgs, m)
	}
	return msgs
}

func byID(msgs []map[string]any, id float64) map[string]any {
	for _, m := range msgs {
		if m["id"] == id {
			return m
		}
	}
	return nil
}

func TestStdioEnforcement(t *testing.T) {
	g, tok, logBuf := newGuard(t)
	msgs := runStdio(t, g, tok,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/sandbox/a"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/shadow"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_shell","arguments":{"command":"id"}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"staging"}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"deploy","arguments":{"env":"prod"}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"tools/call","params":"bad"}`,
		`[{"jsonrpc":"2.0","id":9,"method":"tools/call"}]`,
		`not json`,
	)
	if byID(msgs, 1)["result"] == nil {
		t.Fatal("initialize should pass through")
	}
	tools := byID(msgs, 2)["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("tools/list should hide run_shell, got %v", tools)
	}
	if byID(msgs, 3)["result"] == nil {
		t.Fatal("allowed call should reach server")
	}
	for id, rule := range map[float64]string{4: "arg.path_prefix", 5: "deny_list", 7: "approval_denied", 8: "malformed"} {
		e, ok := byID(msgs, id)["error"].(map[string]any)
		if !ok || e["data"].(map[string]any)["rule"] != rule {
			t.Errorf("id %v: want rule %s, got %v", id, rule, byID(msgs, id))
		}
	}
	if byID(msgs, 6)["result"] == nil {
		t.Fatal("approved high-risk call should pass")
	}
	if res, _ := audit.Verify(bytes.NewReader(logBuf.Bytes())); !res.OK || res.Entries < 15 {
		t.Fatalf("audit log: %+v", res)
	}
	if strings.Contains(logBuf.String(), "/etc/shadow") {
		t.Fatal("raw argument values must not be written to the audit log")
	}
}

func TestStdioBadToken(t *testing.T) {
	g, _, _ := newGuard(t)
	msgs := runStdio(t, g, "mgt1.bogus.token",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/sandbox/a"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if len(msgs) != 1 || msgs[0]["error"].(map[string]any)["data"].(map[string]any)["rule"] != "identity" {
		t.Fatalf("got %v", msgs)
	}
}

func TestExpiryMidSession(t *testing.T) {
	g, tok, _ := newGuard(t)
	g.Now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	v := g.Inspect(context.Background(), tok, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	if v.Forward {
		t.Fatal("expired token must be rejected")
	}
}

func TestHTTP(t *testing.T) {
	g, tok, _ := newGuard(t)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("agent token must not be forwarded upstream")
		}
		pr, pw := io.Pipe()
		go func() { _, _ = io.Copy(pw, r.Body); pw.Close() }()
		var out bytes.Buffer
		fakeServer(pr, &out)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Mcp-Session-Id", "s1")
		_, _ = w.Write(out.Bytes())
	}))
	defer upstream.Close()
	front := httptest.NewServer(&HTTP{Guard: g, Upstream: upstream.URL})
	defer front.Close()

	post := func(token, body string) map[string]any {
		req, _ := http.NewRequest(http.MethodPost, front.URL, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&m)
		return m
	}
	list := post(tok, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	if n := len(list["result"].(map[string]any)["tools"].([]any)); n != 2 {
		t.Fatalf("filtered list want 2 got %d", n)
	}
	if post(tok, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/sandbox/x"}}}`)["result"] == nil {
		t.Fatal("allowed call failed")
	}
	if post(tok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"run_shell","arguments":{}}}`)["error"] == nil {
		t.Fatal("denied call reached upstream")
	}
	if post("nope", `{"jsonrpc":"2.0","id":4,"method":"tools/list"}`)["error"] == nil {
		t.Fatal("bad token accepted")
	}
	req, _ := http.NewRequest(http.MethodPut, front.URL, nil)
	resp, _ := http.DefaultClient.Do(req)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("PUT should be rejected, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestFilterServerMessage(t *testing.T) {
	g, _, _ := newGuard(t)
	if g.FilterServerMessage("docs", false, []byte("{bad")) != nil {
		t.Fatal("unparseable server output must be dropped")
	}
	req := []byte(`{"jsonrpc":"2.0","id":5,"method":"sampling/createMessage","params":{}}`)
	if g.FilterServerMessage("docs", false, req) != nil {
		t.Fatal("server-initiated sampling request must be blocked by default")
	}
	ping := []byte(`{"jsonrpc":"2.0","id":6,"method":"ping"}`)
	if !bytes.Equal(g.FilterServerMessage("docs", false, ping), ping) {
		t.Fatal("ping is allowed by default")
	}
	errResp := []byte(`{"jsonrpc":"2.0","id":5,"error":{"code":-1,"message":"x"}}`)
	if !bytes.Equal(g.FilterServerMessage("docs", true, errResp), errResp) {
		t.Fatal("error response should pass through")
	}
}
