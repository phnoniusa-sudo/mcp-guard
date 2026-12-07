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

- **Transports:** MCP JSON-RPC over stdio (wraps any server command) and a production-minded streamable HTTP server (see [HTTP mode](#http-mode)).
- **Per-agent tool permissions:** allow lists with globs, deny lists that always win, default deny.
- **Argument constraints:** anchored regex, path roots (traversal-safe), URL host and scheme allowlists, max length, and a JSON-Schema subset (`type`, `properties`, `required`, `additionalProperties`, `enum`, `pattern`, `maxLength`, `minimum`, `maximum`, `items`).
- **Tool discovery filtering:** `tools/list` replies only show tools the identity may call.
- **Rate limits:** per agent, per agent and tool, and (HTTP mode) per route or per route and agent.
- **Server-initiated messages:** requests the MCP server sends to the client (sampling, elicitation, roots) are checked against `server_requests` rules; unsolicited responses are dropped.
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
| `internal/proxy` | Shared `Guard`; stdio pump; HTTP server: middleware pipeline, proxy handler, SSE filter, health, TLS, shutdown |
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

For streamable HTTP, see [HTTP mode](#http-mode) below.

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

## HTTP mode

```bash
./bin/mcp-guard http --policy examples/policies/http.yaml --pubkey ~/.mcp-guard/signing.pub \
  --audit-log audit.jsonl --listen 127.0.0.1:8787 --upstream http://127.0.0.1:9000/mcp \
  [--tls-cert cert.pem --tls-key key.pem] [--drain-timeout 15s] [--log-level info]
```

Clients send `Authorization: Bearer <agent token>` and one JSON-RPC message per `POST`.

```mermaid
flowchart LR
  C["Agent / MCP client"] --> RID["RequestID"] --> REC["Recover"] --> LOG["AccessLog<br/>(JSON)"]
  LOG --> H{"/healthz<br/>/readyz"}
  LOG --> RT["MatchRoute<br/>404 / 405"] --> SZ["LimitBody<br/>413"] --> AU["Authenticate<br/>401"] --> AZ["AuthorizeRoute<br/>403"] --> RL["RateLimitRoute<br/>429"] --> P["Proxy handler<br/>Guard: identity, tool policy,<br/>rate limit, approval, audit"]
  P --> U["Upstream MCP server"]
  U -- "JSON or SSE" --> F["FilterServer<br/>tools/list filter, server-request policy,<br/>unsolicited-response drop"] --> C
```

| Capability | Behavior |
|---|---|
| **Middleware pipeline** | `Chain(handler, mw...)` of small `func(http.Handler) http.Handler` stages: request id, panic recovery, access log, route match, size limit, authentication, route authorization, route rate limit. A request that fails an early stage never reaches later stages or the upstream. |
| **Routes** | The `http.routes` list in the policy YAML. Each route has a path (exact, or prefix with `/*`), allowed methods (`POST`, `GET`, `DELETE`), the agents allowed to use it, an optional upstream, a body limit, a rate limit and route-level tool rules. Unknown path is 404, wrong method 405, agent not on the route 403. With no `http:` section a single `/mcp` POST route is created for all agents in the policy. |
| **Per-route policy** | `tools.allow`, `tools.deny` and `tools.require_approval` are an extra restriction on top of the agent policy: a call must pass both. The route also filters `tools/list`, and may override `server_requests`. Deny always wins. |
| **Rate limiting** | Per agent (`agents.<id>.rate_limit`, applies on every route, stdio too), per route (shared by all agents) or per route and agent (`per_agent: true`). Refusals are 429 with `Retry-After`, and are audited. |
| **Size limits** | `http.max_body_bytes` (default 1 MiB), overridable per route; checked on `Content-Length` and enforced while reading, so chunked uploads are cut off too (413). Upstream responses are capped by `max_response_bytes` and SSE events by `max_event_bytes`. A 30 second read deadline applies to request bodies. |
| **Structured logs** | One JSON line per request on stderr (`log/slog`): `request_id`, `method`, `path`, `route`, `agent`, `status`, `bytes`, `duration_ms`, `remote`. Tokens, query strings and bodies are never logged. 4xx logs at warn, 5xx at error, health checks at debug. |
| **Request IDs** | A well-formed `X-Request-ID` (up to 64 characters of `A-Za-z0-9._:-`) is kept, anything else is replaced by a random id. It is echoed on the response, forwarded to the upstream, written to every log line and to every audit event for that request. |
| **Health** | `GET /healthz` is liveness. `GET /readyz` is readiness: 200 only when the server is not draining, an audit log is attached and every configured upstream accepts a TCP connection (results cached for 2 seconds; upstream addresses are not revealed). |
| **Graceful shutdown** | On SIGINT or SIGTERM: `/readyz` turns 503, new connections are refused, open SSE streams are closed (clients reconnect with `Last-Event-ID`), and in-flight requests get `--drain-timeout` (default 15s) to finish. Exceeding it exits with an error. |
| **TLS** | `--tls-cert` and `--tls-key` enable TLS with a minimum of TLS 1.2. Both are required together and are loaded at startup, so a bad key pair fails fast. Without TLS on a non-loopback address a warning is logged. Terminate TLS in front of the proxy if you prefer; the proxy still never forwards the agent token upstream. |
| **Upstream hardening** | Redirects are never followed; only `Content-Type`, `Accept`, `Mcp-Session-Id`, `Mcp-Protocol-Version`, `Last-Event-ID` and `X-Request-ID` are sent upstream; unknown response content types are refused; `Mcp-Session-Id` values are bound to the agent that created them. |

### Streamed responses and server-initiated requests

Every upstream message goes through the same filter, whether it arrives as a JSON body, inside an SSE stream (answer to a `POST`), or on a `GET` stream. The SSE stream is parsed and re-emitted event by event rather than copied byte for byte.

| Message | What happens |
|---|---|
| `tools/list` reply | Filtered to the tools visible to the agent and the route. If it cannot be parsed, it is dropped (fails closed). |
| Server-initiated **request** (`sampling/createMessage`, `elicitation/create`, `roots/list`, ...) | Allowed only if it matches `server_requests.allow` (default: `ping` only). A blocked one is dropped, the server receives a JSON-RPC error for its id so it does not wait forever, and the decision is audited. |
| Server **notification** | Allowed unless it matches `server_requests.deny`. |
| **Response** | Must match a request that was forwarded for this agent and session. Unsolicited or repeated responses are dropped and audited. |
| SSE framing | Event names and ids are validated, comments are replaced by a fixed keepalive, non-JSON data is dropped, and an event larger than `max_event_bytes` ends the stream. |

The same server-request rules and unsolicited-response check apply in stdio mode. What is **not** covered is listed under [Limitations](#limitations).

### HTTP config example

```yaml
server_requests:                     # what the MCP server may initiate
  allow: [ping, roots/list]          # default without this section: [ping]
  deny: [notifications/secret*]
http:
  max_body_bytes: 1048576
  max_response_bytes: 16777216
  max_event_bytes: 4194304
  upstream_timeout_seconds: 30
  routes:
    - name: docs
      path: /mcp/docs
      methods: [POST, GET, DELETE]
      agents: [docs-agent]           # required: routes are deny by default
      max_body_bytes: 65536
      rate_limit: {calls: 120, window_seconds: 60, per_agent: true}
      tools: {allow: [read_file, http_fetch]}
    - name: ops
      path: /mcp/ops
      agents: [ops-agent]
      upstream: http://127.0.0.1:9100/mcp
      rate_limit: {calls: 10, window_seconds: 60}
      tools: {allow: [run_shell], require_approval: [run_shell]}
      server_requests: {allow: [ping]}
```

The full file is [examples/policies/http.yaml](examples/policies/http.yaml). Typos fail at load time: unknown keys, unknown agents on a route, bad globs and unclean paths are rejected.

### What changed in HTTP mode

Version 0.1 had a single-handler HTTP proxy: one fixed `/mcp` path, one global size limit, no request ids, no health endpoints, no TLS or shutdown handling, and SSE responses and server-initiated requests were passed through unfiltered. HTTP mode now has the pipeline, routes, limits, logging, health, TLS and graceful shutdown described above, and the residual risks "SSE passes through unfiltered" and "server-initiated requests are not policy-checked" are closed (with the gaps below stated plainly). Deny by default, the hash-chained audit log and the signed-token flow are unchanged. The audit log gained `request_id` and `route` fields in HTTP mode.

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
| Go, application platform development | Whole codebase: CLI, stdio and HTTP transports, HTTP middleware pipeline, health, TLS and graceful shutdown, `go test -race`, `go vet`, staticcheck in CI |
| Threat modeling and prioritization | [docs/threat-model.md](docs/threat-model.md): DFD, trust boundaries, STRIDE table, ranked risks |
| Application security | Traversal-safe path checks, URL parsing pitfalls (lookalike hosts, userinfo, schemes), strict policy parsing |
| Defense in depth | Identity, then rate limit, then policy, then approval, then audit; server gets a minimal environment and no agent token |

**Affirm, Staff Security Engineer, Enterprise AI**

| Requirement | Where |
|---|---|
| AI/LLM security architecture | Enforcement point at the agent-to-tool boundary; model output treated as untrusted |
| Threat modeling against the OWASP Top 10 for LLMs | Threat model section 4 (LLM01, LLM02, LLM03, LLM05, LLM06, LLM10) plus MITRE ATLAS |
| Securing agentic systems, MCP servers and clients | stdio and streamable HTTP proxy; `tools/list` filtering; policy for server-initiated requests (sampling, elicitation); SSE stream filtering; unsolicited-response dropping |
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

This is a portfolio project, not a hardened product. Known gaps (details in the threat model):

- **No content inspection of tool results.** Only structure is enforced: policy, ids, framing and sizes. Text returned by a tool can still carry injected instructions; the proxy limits what an injected model can do, not what it reads.
- **Allowed server features are trusted.** If you allow `sampling/*` or `elicitation/*`, the server can ask the client's model to generate text or ask the user for input; arguments of server-initiated requests are not inspected.
- **Resources and prompts are not policy-checked.** `resources/*` and `prompts/*` calls are forwarded and logged, not governed by tool rules.
- **No token revocation list.** Tokens are short lived (1 hour maximum); rotate the key to revoke everything.
- **State is in memory.** Rate limit counters, pending-request tracking and session bindings reset on restart and are not shared between proxy instances.
- **Plain TCP readiness check.** `/readyz` checks that the upstream accepts connections, not that it speaks MCP.
- **Audit tail truncation** is detectable only if the head hash is anchored elsewhere.
- **Not implemented:** the legacy HTTP+SSE transport (2024-11-05), WebSocket, per-IP rate limiting, certificate reload without restart.

## License

MIT. See [LICENSE](LICENSE).
