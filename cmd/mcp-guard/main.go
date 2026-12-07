// Command mcp-guard is a policy-enforcing security proxy for MCP servers.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"time"

	"github.com/phnoniusa-sudo/mcp-guard/internal/approval"
	"github.com/phnoniusa-sudo/mcp-guard/internal/audit"
	"github.com/phnoniusa-sudo/mcp-guard/internal/identity"
	"github.com/phnoniusa-sudo/mcp-guard/internal/policy"
	"github.com/phnoniusa-sudo/mcp-guard/internal/proxy"
)

const usage = `mcp-guard: policy-enforcing security proxy for MCP servers

Usage:
  mcp-guard keygen     --out DIR
  mcp-guard token      --key DIR/signing.key --agent ID [--ttl 15m]
  mcp-guard proxy      --policy FILE --pubkey FILE --audit-log FILE -- SERVER_CMD [ARGS...]
  mcp-guard http       --policy FILE --pubkey FILE --audit-log FILE [--listen ADDR] [--upstream URL]
                       [--tls-cert FILE --tls-key FILE] [--drain-timeout 15s] [--log-level info]
  mcp-guard check      --policy FILE --agent ID --tool NAME [--args JSON]
  mcp-guard verify-log FILE

The proxy subcommand reads the agent token from the MCP_GUARD_TOKEN
environment variable. The http subcommand reads it per request from the
Authorization: Bearer header. Routes, limits and server-request rules for
HTTP mode live in the policy file (http: and server_requests:).
Endpoints: /healthz (liveness), /readyz (readiness). Logs are JSON on stderr.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "token":
		err = cmdToken(os.Args[2:])
	case "proxy":
		err = cmdProxy(os.Args[2:])
	case "http":
		err = cmdHTTP(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "verify-log":
		err = cmdVerify(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcp-guard:", err)
		os.Exit(1)
	}
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	out := fs.String("out", "", "directory for signing.key / signing.pub")
	_ = fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("--out is required")
	}
	pub, priv, err := identity.GenerateKey()
	if err != nil {
		return err
	}
	if err := identity.SaveKey(*out, pub, priv); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "wrote %s/signing.key (0600) and %s/signing.pub\n", *out, *out)
	return nil
}

func cmdToken(args []string) error {
	fs := flag.NewFlagSet("token", flag.ExitOnError)
	key := fs.String("key", "", "private key file")
	agent := fs.String("agent", "", "agent identity (token subject)")
	ttl := fs.Duration("ttl", 15*time.Minute, "token lifetime (max 1h)")
	_ = fs.Parse(args)
	priv, err := identity.LoadPrivate(*key)
	if err != nil {
		return err
	}
	tok, err := identity.Issue(priv, *agent, *ttl, time.Now())
	if err != nil {
		return err
	}
	fmt.Println(tok)
	return nil
}

func buildGuard(policyFile, pubFile, logFile string) (*proxy.Guard, *audit.Logger, error) {
	p, err := policy.Load(policyFile)
	if err != nil {
		return nil, nil, err
	}
	pub, err := identity.LoadPublic(pubFile)
	if err != nil {
		return nil, nil, err
	}
	lg, err := audit.OpenFile(logFile)
	if err != nil {
		return nil, nil, err
	}
	var ap approval.Approver = approval.Deny{}
	if p.Approval.Mode == "command" {
		ap = approval.Command{Argv: p.Approval.Command, Timeout: time.Duration(p.Approval.TimeoutSeconds) * time.Second}
	}
	return &proxy.Guard{Policy: p, Limiter: policy.NewLimiter(nil), PubKey: pub, Approver: ap, Log: lg}, lg, nil
}

func cmdProxy(args []string) error {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)
	pf := fs.String("policy", "", "policy YAML")
	kf := fs.String("pubkey", "", "public key file")
	lf := fs.String("audit-log", "mcp-guard-audit.jsonl", "audit log path")
	_ = fs.Parse(args)
	server := fs.Args()
	if len(server) == 0 {
		return fmt.Errorf("missing server command after --")
	}
	g, lg, err := buildGuard(*pf, *kf, *lf)
	if err != nil {
		return err
	}
	defer lg.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	cmd := exec.CommandContext(ctx, server[0], server[1:]...)
	cmd.Stderr = os.Stderr
	// The server inherits a minimal environment: the agent token is not
	// passed through to the server.
	cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s := &proxy.Stdio{Guard: g, Token: os.Getenv("MCP_GUARD_TOKEN")}
	runErr := s.Run(ctx, os.Stdin, os.Stdout, in, out)
	_ = cmd.Wait()
	fmt.Fprintf(os.Stderr, "mcp-guard: audit chain head %s\n", lg.Head())
	return runErr
}

func cmdHTTP(args []string) error {
	fs := flag.NewFlagSet("http", flag.ExitOnError)
	pf := fs.String("policy", "", "policy YAML")
	kf := fs.String("pubkey", "", "public key file")
	lf := fs.String("audit-log", "mcp-guard-audit.jsonl", "audit log path")
	listen := fs.String("listen", "127.0.0.1:8787", "listen address")
	up := fs.String("upstream", "", "default upstream MCP endpoint URL (routes may set their own)")
	cert := fs.String("tls-cert", "", "TLS certificate file (enables TLS, minimum TLS 1.2)")
	key := fs.String("tls-key", "", "TLS private key file")
	drain := fs.Duration("drain-timeout", 15*time.Second, "graceful shutdown drain timeout")
	level := fs.String("log-level", "info", "log level: debug, info, warn, error")
	_ = fs.Parse(args)
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(*level)); err != nil {
		return fmt.Errorf("--log-level: %w", err)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	g, lg, err := buildGuard(*pf, *kf, *lf)
	if err != nil {
		return err
	}
	defer lg.Close()
	srv, err := proxy.NewServer(proxy.ServerConfig{
		Guard: g, Upstream: *up, Addr: *listen, TLSCertFile: *cert, TLSKeyFile: *key,
		DrainTimeout: *drain, Logger: logger,
	})
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return srv.Run(ctx)
}

func cmdCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	pf := fs.String("policy", "", "policy YAML")
	agent := fs.String("agent", "", "agent identity")
	tool := fs.String("tool", "", "tool name")
	raw := fs.String("args", "{}", "tool arguments as JSON")
	_ = fs.Parse(args)
	p, err := policy.Load(*pf)
	if err != nil {
		return err
	}
	var a map[string]any
	if err := json.Unmarshal([]byte(*raw), &a); err != nil {
		return fmt.Errorf("--args: %w", err)
	}
	d := p.Evaluate(*agent, *tool, a)
	b, _ := json.Marshal(d)
	fmt.Println(string(b))
	if d.Outcome == policy.Deny {
		os.Exit(3)
	}
	return nil
}

func cmdVerify(args []string) error {
	if len(args) != 1 {
		return fmt.Errorf("usage: mcp-guard verify-log FILE")
	}
	res, err := audit.VerifyFile(args[0])
	if err != nil {
		return err
	}
	if res.OK {
		fmt.Printf("OK: %d entries, chain intact, head %s\n", res.Entries, res.Head)
		return nil
	}
	fmt.Printf("TAMPERED: line %d: %s (%d entries verified before it)\n", res.BadLine, res.Problem, res.Entries)
	os.Exit(4)
	return nil
}
