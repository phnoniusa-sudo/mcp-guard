package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// HTTP is a minimal streamable-HTTP front end: it accepts single JSON-RPC
// messages via POST, authenticates the bearer token per request, applies
// the same Guard, and forwards allowed messages to an upstream MCP
// endpoint. JSON replies to tools/list are filtered; SSE replies are passed
// through unmodified (documented residual risk).
type HTTP struct {
	Guard    *Guard
	Upstream string
	Client   *http.Client
	MaxBody  int64
}

func (h *HTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "only POST is supported by this proxy", http.StatusMethodNotAllowed)
		return
	}
	limit := h.MaxBody
	if limit <= 0 {
		limit = 1 << 20
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	v := h.Guard.Inspect(r.Context(), token, bytes.TrimSpace(body))
	if !v.Forward {
		w.Header().Set("Content-Type", "application/json")
		if v.Response != nil {
			_ = json.NewEncoder(w).Encode(v.Response)
		} else {
			w.WriteHeader(http.StatusAccepted)
		}
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, h.Upstream, bytes.NewReader(body))
	if err != nil {
		http.Error(w, "bad upstream", http.StatusBadGateway)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if sid := r.Header.Get("Mcp-Session-Id"); sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}
	// The agent's token is NOT forwarded upstream: the proxy is the trust
	// boundary and upstream credentials, if any, belong to the proxy.
	c := h.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
		w.Header().Set("Mcp-Session-Id", sid)
	}
	ct := resp.Header.Get("Content-Type")
	w.Header().Set("Content-Type", ct)
	if strings.HasPrefix(ct, "application/json") {
		rb, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		out := h.Guard.FilterServerMessage(v.Agent, v.IsList, bytes.TrimSpace(rb))
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(out)
		return
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
