package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
)

// Stdio proxies newline-delimited JSON-RPC between a client and a server.
type Stdio struct {
	Guard *Guard
	Token string // the agent's token (from MCP_GUARD_TOKEN)
}

// Run pumps messages until the client closes its input or the server exits.
func (s *Stdio) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	var outMu sync.Mutex
	writeClient := func(b []byte) {
		outMu.Lock()
		defer outMu.Unlock()
		_, _ = clientOut.Write(append(b, '\n'))
	}
	var pendMu sync.Mutex
	pendingList := map[string]string{} // request id -> agent, for tools/list
	agentOf := ""

	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(serverOut)
		sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
		for sc.Scan() {
			line := append([]byte(nil), sc.Bytes()...)
			var probe struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(line, &probe)
			pendMu.Lock()
			agent, isList := pendingList[string(probe.ID)]
			if isList {
				delete(pendingList, string(probe.ID))
			}
			if !isList {
				agent = agentOf
			}
			pendMu.Unlock()
			if out := s.Guard.FilterServerMessage(agent, isList, line); out != nil {
				writeClient(out)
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
			pendMu.Lock()
			agentOf = v.Agent
			pendMu.Unlock()
		}
		if !v.Forward {
			if v.Response != nil {
				b, _ := json.Marshal(v.Response)
				writeClient(b)
			}
			continue
		}
		if v.IsList {
			var probe struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(line, &probe)
			pendMu.Lock()
			pendingList[string(probe.ID)] = v.Agent
			pendMu.Unlock()
		}
		if _, err := serverIn.Write(append(line, '\n')); err != nil {
			return err
		}
	}
	_ = serverIn.Close()
	<-done
	return sc.Err()
}
