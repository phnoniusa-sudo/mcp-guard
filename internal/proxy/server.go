package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
)

// ServerConfig configures the production HTTP server.
type ServerConfig struct {
	Guard *Guard
	// Upstream is the default MCP endpoint for routes that do not set one.
	Upstream string
	// Addr is the listen address; Listener (if set) is used instead (tests).
	Addr     string
	Listener net.Listener
	// TLSCertFile and TLSKeyFile enable TLS (minimum version 1.2). Both or neither.
	TLSCertFile string
	TLSKeyFile  string
	// DrainTimeout bounds graceful shutdown (default 15s).
	DrainTimeout time.Duration
	// DialTimeout bounds each upstream reachability probe for /readyz (default 2s).
	DialTimeout time.Duration
	// ReadyCacheTTL is how long /readyz caches upstream probe results
	// (default 2s; negative disables caching).
	ReadyCacheTTL time.Duration
	Logger        *slog.Logger
}

// Server wires the middleware pipeline, health endpoints, TLS and graceful
// shutdown around the HTTP proxy handler.
type Server struct {
	cfg      ServerConfig
	log      *slog.Logger
	http     *HTTP
	tlsConf  *tls.Config
	draining atomic.Bool
	drainCh  chan struct{}

	readyMu   sync.Mutex
	readyAt   time.Time
	readyRes  map[string]string
	readyOK   bool
	upstreams []upstreamRef
}

type upstreamRef struct{ label, url string }

// NewServer validates the configuration (upstreams, TLS files) so that
// misconfiguration fails at startup rather than on the first request.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Guard == nil || cfg.Guard.Policy == nil {
		return nil, errors.New("server: guard with a policy is required")
	}
	if cfg.DrainTimeout <= 0 {
		cfg.DrainTimeout = 15 * time.Second
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 2 * time.Second
	}
	if cfg.ReadyCacheTTL == 0 {
		cfg.ReadyCacheTTL = 2 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewJSONHandler(os.Stderr, nil))
	}
	s := &Server{cfg: cfg, log: cfg.Logger, drainCh: make(chan struct{})}

	seen := map[string]bool{}
	for _, r := range cfg.Guard.Policy.Routes() {
		up := r.Upstream
		if up == "" {
			up = cfg.Upstream
		}
		if up == "" {
			return nil, fmt.Errorf("server: route %q has no upstream and no default --upstream was given", r.Name)
		}
		if err := policy.ValidateUpstream(up); err != nil {
			return nil, fmt.Errorf("server: route %q: %w", r.Name, err)
		}
		if !seen[up] {
			seen[up] = true
			s.upstreams = append(s.upstreams, upstreamRef{label: r.Name, url: up})
		}
	}
	if (cfg.TLSCertFile == "") != (cfg.TLSKeyFile == "") {
		return nil, errors.New("server: TLS needs both a certificate and a key")
	}
	if cfg.TLSCertFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("server: loading TLS key pair: %w", err)
		}
		s.tlsConf = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	}
	_, _, _, timeout := cfg.Guard.Policy.Limits()
	s.http = &HTTP{Guard: cfg.Guard, Upstream: cfg.Upstream, Client: NewUpstreamClient(timeout),
		Logger: cfg.Logger, Draining: s.drainCh}
	return s, nil
}

// Handler returns the complete handler: health endpoints plus the proxy
// pipeline, all behind request-id, panic recovery and access logging.
//
//	request -> RequestID -> Recover -> AccessLog -+-> /healthz, /readyz
//	                                              +-> MatchRoute -> LimitBody -> Authenticate
//	                                                  -> AuthorizeRoute -> RateLimitRoute -> HTTP proxy
func (s *Server) Handler() http.Handler {
	g := s.cfg.Guard
	proxy := Chain(s.http,
		MatchRoute(g.Policy),
		LimitBody(g.Policy),
		Authenticate(g),
		AuthorizeRoute(g),
		RateLimitRoute(g),
	)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.healthz)
	mux.HandleFunc("GET /readyz", s.readyz)
	mux.Handle("/", proxy)
	return Chain(mux, RequestID(), Recover(s.log), AccessLog(s.log))
}

func (s *Server) healthz(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// readyz reports 200 only when the proxy can do useful work: it is not
// draining, an audit log is attached, and every configured upstream accepts
// TCP connections. Probe results are cached for 2 seconds so that frequent
// probes cannot be used to hammer the upstream.
func (s *Server) readyz(w http.ResponseWriter, _ *http.Request) {
	if s.draining.Load() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "draining"})
		return
	}
	checks, ok := s.readiness()
	status, code := "ready", http.StatusOK
	if !ok {
		status, code = "not_ready", http.StatusServiceUnavailable
	}
	writeJSON(w, code, map[string]any{"status": status, "checks": checks})
}

func (s *Server) readiness() (map[string]string, bool) {
	s.readyMu.Lock()
	defer s.readyMu.Unlock()
	if s.readyRes != nil && time.Since(s.readyAt) < s.cfg.ReadyCacheTTL {
		return s.readyRes, s.readyOK
	}
	res := map[string]string{}
	ok := true
	if s.cfg.Guard.Log == nil {
		res["audit_log"], ok = "missing", false
	} else {
		res["audit_log"] = "ok"
	}
	for _, u := range s.upstreams {
		key := "upstream:" + u.label
		if err := s.dial(u.url); err != nil {
			res[key], ok = "unreachable", false
		} else {
			res[key] = "ok"
		}
	}
	s.readyRes, s.readyOK, s.readyAt = res, ok, time.Now()
	return res, ok
}

func (s *Server) dial(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	c, err := net.DialTimeout("tcp", net.JoinHostPort(u.Hostname(), port), s.cfg.DialTimeout)
	if err != nil {
		return err
	}
	return c.Close()
}

// Run serves until ctx is cancelled (wire it to SIGINT/SIGTERM), then drains:
// /readyz turns 503, open SSE streams are closed, new connections are
// refused, and in-flight requests get DrainTimeout to finish. It returns an
// error if the drain timeout is exceeded.
func (s *Server) Run(ctx context.Context) error {
	ln := s.cfg.Listener
	if ln == nil {
		var err error
		if ln, err = net.Listen("tcp", s.cfg.Addr); err != nil {
			return err
		}
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		TLSConfig:         s.tlsConf,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(s.log.Handler(), slog.LevelWarn),
	}
	if host, _, err := net.SplitHostPort(ln.Addr().String()); err == nil && s.tlsConf == nil {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			s.log.Warn("listening without TLS on a non-loopback address; agent tokens travel in clear text",
				slog.String("addr", ln.Addr().String()))
		}
	}
	s.log.Info("listening", slog.String("addr", ln.Addr().String()), slog.Bool("tls", s.tlsConf != nil),
		slog.Int("routes", len(s.cfg.Guard.Policy.Routes())))

	errc := make(chan error, 1)
	go func() {
		if s.tlsConf != nil {
			errc <- srv.ServeTLS(ln, "", "")
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	s.log.Info("shutdown_started", slog.String("drain_timeout", s.cfg.DrainTimeout.String()))
	s.draining.Store(true)
	close(s.drainCh)
	shCtx, cancel := context.WithTimeout(context.Background(), s.cfg.DrainTimeout)
	defer cancel()
	if err := srv.Shutdown(shCtx); err != nil {
		_ = srv.Close()
		s.log.Error("shutdown_drain_timeout", slog.String("error", err.Error()))
		return fmt.Errorf("drain timeout exceeded: %w", err)
	}
	<-errc
	s.log.Info("shutdown_complete")
	return nil
}
