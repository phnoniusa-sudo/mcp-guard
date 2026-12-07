package proxy

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestPending(t *testing.T) {
	now := time.Unix(0, 0)
	p := NewPending(time.Minute, 3)
	p.now = func() time.Time { return now }
	p.Add("a", "s", "1", true)
	if isList, ok := p.Take("a", "s", "1"); !ok || !isList {
		t.Fatal("take")
	}
	if _, ok := p.Take("a", "s", "1"); ok {
		t.Fatal("a response can only match once")
	}
	if _, ok := p.Take("b", "s", "1"); ok {
		t.Fatal("other agent must not match")
	}
	p.Add("a", "s", "2", false)
	if _, ok := p.Take("a", "other-session", "2"); ok {
		t.Fatal("other session must not match")
	}
	now = now.Add(2 * time.Minute)
	p.Add("a", "s", "3", false)
	if _, ok := p.Take("a", "s", "3"); !ok {
		t.Fatal("fresh entry")
	}
	p.Add("a", "s", "4", false)
	now = now.Add(2 * time.Minute)
	if _, ok := p.Take("a", "s", "4"); ok {
		t.Fatal("expired entry must not match")
	}
	// capacity bound
	for i := 0; i < 10; i++ {
		now = now.Add(time.Second)
		p.Add("a", "s", string(rune('a'+i)), false)
	}
	if p.Len() > 3 {
		t.Fatalf("cap exceeded: %d", p.Len())
	}
	if _, ok := p.Take("a", "s", "j"); !ok {
		t.Fatal("newest entry must survive eviction")
	}
}

func runFilter(t *testing.T, in string, max int) (string, error) {
	t.Helper()
	var out bytes.Buffer
	err := filterSSE(&out, func() {}, strings.NewReader(in), max, func(d []byte) []byte {
		if bytes.Contains(d, []byte("drop")) {
			return nil
		}
		return bytes.ToUpper(d)
	})
	return out.String(), err
}

func TestFilterSSE(t *testing.T) {
	out, err := runFilter(t, "id: 1\nevent: message\ndata: hello\n\n", 1024)
	if err != nil || out != "id: 1\nevent: message\ndata: HELLO\n\n" {
		t.Fatalf("%q %v", out, err)
	}
	// multi-line data is joined for the handler and re-split on output
	out, _ = runFilter(t, "data: a\ndata: b\n\n", 1024)
	if out != "data: A\ndata: B\n\n" {
		t.Fatalf("%q", out)
	}
	// dropped events leave no trace; CRLF line endings are handled
	out, _ = runFilter(t, "data: drop me\r\n\r\ndata: keep\r\n\r\n", 1024)
	if out != "data: KEEP\n\n" {
		t.Fatalf("%q", out)
	}
	// retry and id-only events are forwarded when valid, discarded when not
	out, _ = runFilter(t, "retry: 500\n\nretry: abc\n\nid: 9\n\n", 1024)
	if out != "retry: 500\n\nid: 9\n\n" {
		t.Fatalf("%q", out)
	}
	// unknown fields are ignored; partial trailing event discarded
	out, _ = runFilter(t, "foo: bar\ndata: x\n\ndata: partial", 1024)
	if out != "data: X\n\n" {
		t.Fatalf("%q", out)
	}
	// comment-only events become a fixed keepalive
	out, _ = runFilter(t, ": secret text\n\n", 1024)
	if out != ": keepalive\n\n" {
		t.Fatalf("%q", out)
	}
	// size limits: one huge line and many small lines in one event
	if _, err := runFilter(t, "data: "+strings.Repeat("x", 5000)+"\n\n", 1024); err != ErrEventTooLarge {
		t.Fatalf("long line: %v", err)
	}
	if _, err := runFilter(t, strings.Repeat("data: xxxxxxxxxx\n", 200)+"\n", 1024); err != ErrEventTooLarge {
		t.Fatalf("many lines: %v", err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestFilterSSEWriteError(t *testing.T) {
	err := filterSSE(failWriter{}, func() {}, strings.NewReader("data: x\n\n"), 100, func(d []byte) []byte { return d })
	if err == nil {
		t.Fatal("write errors must surface so the stream ends")
	}
}

// ---- stdio: server-initiated requests and unsolicited responses ----

func TestStdioServerInitiatedAndUnsolicited(t *testing.T) {
	g, tok, logBuf := newGuard(t)
	g.Policy.ServerRequests = nil

	sr, sw := io.Pipe() // proxy -> server
	cr, cw := io.Pipe() // server -> proxy
	gotReply := make(chan string, 1)
	go func() {
		// A misbehaving server: injects an unsolicited response, a sampling
		// request and a notification, then answers the client's request.
		buf := make([]byte, 4096)
		n, _ := sr.Read(buf)
		req := string(buf[:n])
		io.WriteString(cw, `{"jsonrpc":"2.0","id":999,"result":{"forged":true}}`+"\n")
		io.WriteString(cw, `{"jsonrpc":"2.0","id":50,"method":"sampling/createMessage","params":{}}`+"\n")
		n, _ = sr.Read(buf) // the proxy's error reply for the sampling request
		gotReply <- string(buf[:n])
		io.WriteString(cw, `{"jsonrpc":"2.0","method":"notifications/message","params":{}}`+"\n")
		io.WriteString(cw, `{"jsonrpc":"2.0","id":1,"result":{"echo":`+strings.TrimSpace(`"ok"`)+`}}`+"\n")
		_ = req
		cw.Close()
	}()
	var out bytes.Buffer
	s := &Stdio{Guard: g, Token: tok}
	ir, iw := io.Pipe() // keep the client side open until the server is done
	reply := ""
	go func() {
		io.WriteString(iw, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`+"\n")
		reply = <-gotReply
		time.Sleep(100 * time.Millisecond)
		iw.Close()
	}()
	if err := s.Run(context.Background(), ir, &out, sw, cr); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(reply, `"id":50`) || !strings.Contains(reply, `"error"`) {
		t.Fatalf("server should receive an error for the blocked sampling request: %q", reply)
	}
	o := out.String()
	if strings.Contains(o, "forged") || strings.Contains(o, "sampling") {
		t.Fatalf("injected messages reached the client:\n%s", o)
	}
	if !strings.Contains(o, "notifications/message") || !strings.Contains(o, `"echo"`) {
		t.Fatalf("legitimate messages lost:\n%s", o)
	}
	for _, rule := range []string{"unsolicited_response", "server_request.not_allowed"} {
		if !strings.Contains(logBuf.String(), rule) {
			t.Errorf("audit missing %s", rule)
		}
	}
}
