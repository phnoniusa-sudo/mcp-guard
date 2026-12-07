package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Stdio proxies newline-delimited JSON-RPC between a client and a server.
type Stdio struct {
	Guard *Guard
	Token string // the agent's token (from MCP_GUARD_TOKEN)
}

// Run pumps messages until the client closes its input or the server exits.
// Server-initiated requests are checked against the server_requests policy
// (blocked ones are answered with an error written back to the server), and
// responses that do not match a forwarded request are dropped.
func (s *Stdio) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	var outMu, inMu sync.Mutex
	writeClient := func(b []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(append(b, '\n'))
	}
	writeServer := func(b []byte) error {
		inMu.Lock()
		defer inMu.Unlock()
		_, err := serverIn.Write(append(b, '\n'))
		return err
	}
	pending := NewPending(10*time.Minute, 10000)
	var agentMu sync.Mutex
	agentOf := ""

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			agentMu.Lock()
			agent := agentOf
			agentMu.Unlock()
			out := s.Guard.FilterServer(ServerContext{Agent: agent, Pending: pending}, line)
			if out.Forward != nil {
				writeClient(out.Forward)
			}
			if out.Reply != nil {
				_ = writeServer(out.Reply)
			}
		}
	}()

	sc := bufio.NewScanner(clientIn)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := append([]byte(nil), sc.Bytes()...)
		if len(line) == 0 {
			continue
		}
		v := s.Guard.Inspect(ctx, s.Token, line)
		if v.Agent != "" {
			agentMu.Lock()
			agentOf = v.Agent
			agentMu.Unlock()
		}
		if !v.Forward {
			if v.Response != nil {
				b, _ := json.Marshal(v.Response)
				writeClient(b)
			}
			continue
		}
		if len(v.ID) > 0 && string(v.ID) != "null" {
			pending.Add(v.Agent, "", string(v.ID), v.IsList)
		}
		if err := writeServer(line); err != nil {
			return err
		}
	}
	_ = serverIn.Close()
	<-done
	return sc.Err()
}
