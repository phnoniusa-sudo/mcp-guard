# mcp-guard

[![ci](https://github.com/phnoniusa-sudo/mcp-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/phnoniusa-sudo/mcp-guard/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.22%2B-00ADD8)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A policy-enforcing security proxy that sits between an AI agent (MCP client)
and MCP servers. Every `tools/call` and `tools/list` is checked against a YAML
policy for that agent's identity; blocked calls get a JSON-RPC error with a
reason, and every decision lands in a tamper-evident audit log.

The core idea: **you cannot reliably stop a model from being prompt-injected,
but you can stop an injected model from doing damage.** mcp-guard enforces
least privilege at the agent-to-tool trust boundary.

## Features

- **Transports:** MCP JSON-RPC over stdio (wraps any server command) and a minimal streamable HTTP front end.
- **Per-agent tool permissions:** allow lists with globs, deny lists that always win, default deny.
- **Argument constraints:** anchored regex, path roots (traversal-safe), URL host and scheme allowlists, max length, and a JSON-Schema subset (`type`, `properties`, `required`, `additionalProperties`, `enum`, `pattern`, `maxLength`, `minimum`, `maximum`, `items`).
- **Tool discovery filtering:** `tools/list` replies only show tools the identity may call.
- **Rate limits:** per agent or per agent and tool.
- **Human approval hook:** high-risk tools call an external approver (exit 0 = approve); timeouts and errors fail closed.
- **Non-human identity:** short-lived Ed25519-signed agent tokens (max 1h), keys generated at runtime, checked on every message.
- **Tamper-evident audit log:** hash-chained JSONL plus `mcp-guard verify-log`; argument values are stored as SHA-256 hashes, not in clear text.
- **CI-friendly:** `mcp-guard check` dry-runs a decision and exits non-zero on deny.

## Architecture

```mermaid
flowchart LR
  A["AI agent<br/>(MCP client)"] -- "JSON-RPC (stdio or HTTP)<br/>+ signed agent token" --> P
  subgraph P["mcp-guard"]
    direction TB
    I["Identity check<br/>(Ed25519, expiry, audience)"] --> RL["Rate limiter"]
    RL --> PE["Policy engine<br/>allow/deny, args, schema"]
    PE -- "high-risk" --> AP["Approval hook<br/>(fail closed)"]
    F["tools/list filter"]
  end
  P -- "allowed calls only" --> S["MCP server"]
  S -- "results" --> F --> A
  P --> L[("Hash-chained<br/>JSONL audit log")]
  L --> V["mcp-guard verify-log"]
```

Code layout:

| Path | Purpose |
|---|---|
| `cmd/mcp-guard` | CLI: `proxy`, `http`, `keygen`, `token`, `check`, `verify-log` |
| `internal/policy` | YAML policy, evaluation, JSON-Schema subset, rate limiter |
| `internal/proxy` | Shared `Guard`, stdio pump, HTTP handler |
| `internal/identity` | Token issue and verify, key files |
| `internal/audit` | Hash-chained log writer and verifier |
| `internal/approval` | Deny and command approvers |
| `cmd/toy-mcp-server` | Demo server: `read_file`, `http_fetch`, `run_shell` (all simulated) |
| `cmd/demo-agent` | Scripted "prompt-injected agent" used by the demo |
| `docs/threat-model.md` | DFD, trust boundaries, STRIDE, OWASP LLM Top 10 2025 and MITRE ATLAS mapping |

## Setup

Requires Go 1.22 or newer.

```bash
git clone https://github.com/phnoniusa-sudo/mcp-guard && cd mcp-guard
make build      # bin/mcp-guard, bin/toy-mcp-server, bin/demo-agent
make test       # go test -race ./...
make lint       # gofmt + go vet
```

Wrap any stdio MCP server:

```bash
./bin/mcp-guard keygen --out ~/.mcp-guard           # private key written 0600, never commit it
export MCP_GUARD_TOKEN="$(./bin/mcp-guard token --key ~/.mcp-guard/signing.key --agent docs-agent --ttl 15m)"
./bin/mcp-guard proxy --policy examples/policies/demo.yaml \
  --pubkey ~/.mcp-guard/signing.pub --audit-log audit.jsonl -- <your-mcp-server-command>
```

In an MCP client config, point the server command at `mcp-guard proxy ... -- <server>`.

Streamable HTTP (the token travels in `Authorization: Bearer`, checked per request and not forwarded upstream):

```bash
./bin/mcp-guard http --policy examples/policies/demo.yaml --pubkey ~/.mcp-guard/signing.pub \
  --audit-log audit.jsonl --listen 127.0.0.1:8787 --upstream http://127.0.0.1:9000/mcp
```

## Policy example

```yaml
version: 1
default_decision: deny
approval: {mode: command, command: ["./scripts/demo-approver.sh"], timeout_seconds: 10}
agents:
  docs-agent:
    allow:
      - tool: read_file
        args: {path: {required: true, path_prefixes: ["/sandbox/docs"], max_length: 256}}
      - tool: http_fetch
        args: {url: {required: true, url_hosts: ["docs.example.com"], url_schemes: ["https"]}}
    deny: ["run_shell"]
    rate_limit: {calls: 6, window_seconds: 60}
  ops-agent:
    allow:
      - tool: run_shell
        schema:
          type: object
          required: [command]
          additionalProperties: false
          properties: {command: {type: string, maxLength: 64, pattern: "^[a-z][a-z0-9 ._-]*$"}}
    require_approval: ["run_shell"]
```

## Demo

```bash
make demo       # or ./scripts/demo.sh
```

The demo generates a signing key at runtime, issues 5-minute tokens, and
runs three scripted scenarios through the real proxy against the toy server.
Every tool is simulated: no network access, and `run_shell` never executes.

1. **docs-agent** fetches a page with a hidden (benign, illustrative) instruction to dump the environment and send it to an outside host. The simulated agent "obeys"; mcp-guard blocks the shell call (deny list), the exfiltration URL (host allowlist), a lookalike host, a path traversal, and a burst of calls (rate limit).
2. **ops-agent** may use `run_shell` only with human approval: `uptime` is approved by the simulated on-call approver, an outbound command is declined, and `uptime; env` fails the argument schema.
3. A token signed by an unknown key is rejected before anything reaches the server.

Then the audit log is verified, one entry is flipped from deny to allow, and `verify-log` reports the exact line.

Full output: [docs/demo-output.txt](docs/demo-output.txt)

![mcp-guard demo output](docs/demo.png)

## What this demonstrates

Mapped to the requirements in three public job postings.

**Tailscale, Security Software Engineer**

| Requirement | Where |
|---|---|
| Go, application platform development | Whole codebase: CLI, stdio and HTTP transports, `go test -race`, `go vet`, staticcheck in CI |
| Threat modeling and prioritization | [docs/threat-model.md](docs/threat-model.md): DFD, trust boundaries, STRIDE table, ranked risks |
| Application security | Traversal-safe path checks, URL parsing pitfalls (lookalike hosts, userinfo, schemes), strict policy parsing |
| Defense in depth | Identity, then rate limit, then policy, then approval, then audit; server gets a minimal environment and no agent token |

**Affirm, Staff Security Engineer, Enterprise AI**

| Requirement | Where |
|---|---|
| AI/LLM security architecture | Enforcement point at the agent-to-tool boundary; model output treated as untrusted |
| Threat modeling against the OWASP Top 10 for LLMs | Threat model section 4 (LLM01, LLM02, LLM03, LLM05, LLM06, LLM10) plus MITRE ATLAS |
| Securing agentic systems, MCP servers and clients | stdio and streamable HTTP proxy; `tools/list` filtering; server-initiated requests logged |
| Tool-permission models | Per-identity allow and deny lists, argument constraints, approval tiers (`internal/policy`) |
| Agent-to-tool trust boundaries | Trust boundaries TB0 to TB3 in the threat model, enforced in `internal/proxy` |
| IAM for agent identities | Short-lived signed tokens per non-human identity, expiry enforced mid-session (`internal/identity`) |
| AI governance artifacts | Audit log with reasons and approver notes as review evidence; documented residual risks |

**Fastly, Sr. Security Engineer, Vulnerability Management**

| Requirement | Where |
|---|---|
| Agentic workflows for security tasks | Guardrails that let security automation agents use tools safely |
| Python or Go | Go |
| CI/CD | GitHub Actions: format, vet, staticcheck, race tests, end-to-end demo; `mcp-guard check` for policy tests in pipelines |

See also the companion project [vulnops-agent](https://github.com/phnoniusa-sudo/vulnops-agent) (AI-assisted vulnerability triage).

## Limitations

This is a portfolio project, not a hardened product. See the residual risks
in the threat model: no token revocation list yet, SSE responses pass
through unfiltered in HTTP mode, and server-initiated requests are logged
but not yet policy-checked.

## License

MIT. See [LICENSE](LICENSE).
