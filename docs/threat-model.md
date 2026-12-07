# mcp-guard threat model

Scope: an AI agent (MCP client driven by an LLM) calling tools on one or more
MCP servers through `mcp-guard`. Method: data-flow diagram, trust
boundaries, STRIDE per element, then mapping to the OWASP Top 10 for LLM
Applications (2025) and MITRE ATLAS. Last reviewed: December 2026 (updated for the HTTP mode hardening).

## 1. System and assets

| Asset | Why it matters |
|---|---|
| Tool capabilities (file read, outbound HTTP, shell, ticketing, deploy) | Each one is a way for model output to cause real side effects |
| Data reachable through tools (files, internal URLs, environment) | Confidentiality; target of exfiltration via tool arguments |
| Agent identities and signing key | Whoever holds a valid token gets that agent's permissions |
| Policy file | Defines the whole permission model; a weakened policy is a silent compromise |
| Audit log | Evidence for incident response and for governance reviews |

## 2. Data flow and trust boundaries

```mermaid
flowchart LR
  subgraph TB0["Untrusted content"]
    W["Web pages, tickets, docs, emails<br/>(may carry hidden instructions)"]
  end
  subgraph TB1["Agent runtime (model output is untrusted)"]
    U["User / task"] --> A["LLM agent<br/>(MCP client)"]
  end
  subgraph TB2["Enforcement point"]
    G["mcp-guard<br/>identity check, policy engine,<br/>rate limiter, approval hook"]
    L[("Hash-chained<br/>audit log")]
    H["Human approver"]
  end
  subgraph TB3["Tool side"]
    S["MCP server(s)"] --> R["Files, HTTP, shell, APIs"]
  end
  W -. "tool results flow back into context" .-> A
  A -- "JSON-RPC + short-lived token" --> G
  G -- "allowed calls only<br/>(token stripped)" --> S
  S -- "results, filtered tools/list" --> G
  G --> A
  G --> L
  G <-. "high-risk calls" .-> H
  K["Key holder<br/>(issues tokens)"] -. "signed tokens" .-> A
```

Trust boundaries:

- **TB0 to TB1:** anything a tool returns (web pages, file contents, tickets) re-enters the model's context and may contain instructions. This is the indirect prompt injection path and the reason the model's tool calls cannot be trusted.
- **TB1 to TB2:** the proxy treats every message from the agent as untrusted. Identity comes only from a signed token, never from fields inside the message.
- **TB2 to TB3:** the server receives only calls the policy allowed. The agent's token is not forwarded and the stdio server gets a minimal environment.
- **TB2 to human:** approval is out of band and fails closed (timeout, error or no approver means deny).

## 3. STRIDE

| # | Element | Threat (STRIDE) | Example | Control in mcp-guard | Residual risk |
|---|---|---|---|---|---|
| S1 | Agent to proxy | **Spoofing** | Agent claims to be a more privileged identity | Ed25519-signed tokens; subject taken from the token only; forged keys rejected (`identity` rule) | A stolen valid token works until it expires (max 1h, demo 5m) |
| S2 | Token lifecycle | **Spoofing** | Replay of an old token | `exp` checked on every message, so expiry applies mid-session; lifetime capped at issue and verify | No revocation list; rotate the key to revoke everything |
| T1 | Tool arguments | **Tampering** | `../../etc/passwd`, lookalike hosts, `file://`, credentials in URLs | Path cleaning plus root containment, host allowlists with exact or `*.` suffix match, scheme allowlist, regex anchoring, JSON-schema subset | Allowed tools can still be misused within their allowed scope |
| T2 | Policy file | **Tampering** | Typo or edit widens access | Strict YAML (unknown keys rejected), `default_decision: deny` is mandatory, `mcp-guard check` for CI dry-runs | File integrity depends on repo review and deployment controls |
| T3 | Audit log | **Tampering** | Delete or edit a "deny" entry | SHA-256 hash chain; `verify-log` pinpoints the first bad line; proxy refuses to extend a broken log | Tail truncation and full-chain rewrite need the head hash anchored elsewhere (SIEM, ticket) |
| R1 | Decisions | **Repudiation** | "The agent never tried that" | Every message logged with identity, tool, arg names, arg SHA-256, decision, rule, reason, approver note | Log host compromise; ship logs off-box |
| I1 | Tool results | **Information disclosure** | Agent exfiltrates data through an allowed tool's arguments (`?data=...`) | Egress host allowlist; arguments stored as hashes, not raw values | Data can leak through allowed hosts or covert channels in allowed args |
| I2 | Tool discovery | **Information disclosure** | Model learns about tools it should not use | `tools/list` responses filtered per identity and per route, in JSON bodies and SSE streams; unparseable replies are dropped | Tool names may still be known from documentation |
| D1 | Proxy and server | **Denial of service** | Runaway loop, cost harvesting, oversized or slow requests | Per-agent, per-tool, per-route and per-route-per-agent rate limits (429 with `Retry-After`); request, response and SSE-event size limits; body read deadline; header and idle timeouts; graceful drain | Fixed windows allow bursts at window edges; no per-IP limiting; in-memory counters are per instance |
| E1 | Tool layer | **Elevation of privilege** | Injected instructions drive `run_shell` | Deny lists, default deny, human approval for high-risk tools, schema pattern blocks `;` chaining | A careless approver; approval fatigue |
| E2 | Server-initiated requests | **Elevation of privilege** | Server sends sampling or elicitation requests to the client, or injects responses to calls the agent never made | `server_requests` policy (default: `ping` only), blocked requests answered with an error, unsolicited responses dropped, applied to stdio, HTTP bodies, POST streams and GET streams | A server-initiated request that policy allows is trusted; its arguments are not inspected |
| E3 | HTTP routes and sessions | **Elevation of privilege** | Agent uses a route or another agent's session it was not given | Deny-by-default routes with per-route agent lists (403), session ids bound to the creating agent, route-level tool rules that only narrow agent rights | Session binding and pending-request tracking are in memory per instance |
| T4 | Upstream responses | **Tampering** | Compromised server returns redirects, odd content types, oversized or malformed frames | Redirects not followed, content types allowlisted, size caps, SSE re-framed event by event, event names and ids validated | Valid-looking but malicious tool results (see residual risks) |

## 4. OWASP Top 10 for LLM Applications (2025) mapping

| OWASP 2025 | Relevance to an MCP agent | mcp-guard control | Demo step |
|---|---|---|---|
| **LLM01 Prompt Injection** | Indirect injection in fetched content steers tool calls | Does not try to detect injection in text; constrains what any injected instruction can do (deny lists, allowlists, approval) | docs scenario steps 3 to 6 |
| **LLM02 Sensitive Information Disclosure** | Secrets read via tools and sent out via other tools | Path roots, egress host allowlist, hashed arguments in logs, token not passed to server | steps 2 and 5 |
| **LLM03 Supply Chain** | Third-party MCP servers with broad or changing tools | Tools must be explicitly allowed per identity; new server tools are hidden and blocked by default | `tools/list` filtering |
| LLM04 Data and Model Poisoning | Out of scope (no training or RAG store in the proxy) | n/a | n/a |
| **LLM05 Improper Output Handling** | Model output passed unvalidated to a shell or file API | Argument schema and regex validation before anything reaches the server | ops step 3 |
| **LLM06 Excessive Agency** | Agent has more tools, permissions or autonomy than needed | Least privilege per identity, default deny, human approval for high-risk tools | ops steps 1 and 2 |
| LLM07 System Prompt Leakage | Not addressed by a tool proxy | n/a | n/a |
| LLM08 Vector and Embedding Weaknesses | Out of scope | n/a | n/a |
| LLM09 Misinformation | Out of scope | n/a | n/a |
| **LLM10 Unbounded Consumption** | Tool-call loops, cost and resource exhaustion | Rate limits per agent and per tool | docs steps 7 and 8 |

## 5. MITRE ATLAS mapping

| ATLAS technique | How it shows up | Mitigating control |
|---|---|---|
| AML.T0051.001 LLM Prompt Injection: Indirect | Hidden instructions in a fetched page | Policy constrains resulting actions; approval for high-risk tools |
| AML.T0053 LLM Plugin Compromise (agent tool invocation) | Injected model uses its tools against the user | Per-identity allow and deny lists, argument constraints |
| AML.T0057 LLM Data Leakage | Data pushed out through tool arguments | Egress host allowlist; path roots |
| AML.T0034 Cost Harvesting / AML.T0029 Denial of ML Service | Loops that burn quota or overload servers | Rate limits |
| AML.T0010 ML Supply Chain Compromise | A malicious or updated MCP server adds tools | Default deny; tools hidden unless allowed |

ATLAS technique names change between releases; IDs above follow the public
ATLAS matrix as of 2025 and should be re-checked when it is updated.

## 6. Prioritization

Ranked by likelihood times impact for a typical internal agent deployment:

1. **E1 / LLM06** (shell or write tools driven by injected text): highest impact, already common. Controls: default deny plus approval. Done.
2. **I1 / LLM02** (exfiltration through allowed tools): likely, hard to see. Controls: egress allowlist and logging. Done, residual risk accepted with monitoring.
3. **S1** (token theft): moderate. Controls: short TTL, audience, signature. Revocation is on the roadmap.
4. **T3** (log tampering): lower likelihood, high value for investigations. Controls: hash chain. Anchoring is an operational step.
5. **E2** (server-initiated requests): emerging. Policy-checked in both transports (default allows `ping` only); allowed requests remain trusted, see section 7.

## 7. Residual risks and roadmap

Closed in the HTTP hardening release: SSE responses are now parsed and filtered (they used to pass through unmodified), `tools/list` filtering applies to SSE streams, a malformed `tools/list` reply is dropped (fails closed), and server-initiated requests (sampling, elicitation, roots, and others) are policy-checked in both transports. Unsolicited responses are dropped.

Remaining, stated plainly:

- **Allowed tools can still be abused within scope.** The proxy limits blast radius; it does not judge intent.
- **No content inspection of tool results** (by design, to avoid a false sense of safety). Text inside results can still carry injected instructions. Pair with output-side guardrails and keep the tool set small.
- **Allowed server-initiated requests are trusted.** If `sampling/*` or `elicitation/*` is allowed, the server can steer the client's model or prompt the user. Their arguments are not inspected. Leave them blocked unless the use case needs them.
- **`resources/*` and `prompts/*` are forwarded and logged, not governed.** Route and agent policy covers tools only.
- **Token handling:** no revocation list; a stolen token works until expiry (1 hour maximum). Tokens travel in clear text if TLS is not enabled or terminated in front of the proxy.
- **In-memory state:** rate limit counters, pending-request tracking and session bindings are per process and reset on restart. Running several instances multiplies the effective rate limits.
- **Readiness is a TCP connect,** not an MCP handshake, and the health endpoints are unauthenticated: expose them only to the orchestrator.
- **Audit log:** tail truncation and a full rewrite are detectable only with the head hash anchored elsewhere (SIEM, ticket). The log file has a single writer; there is no rotation.
- **Not implemented:** legacy HTTP+SSE transport, WebSocket, per-IP rate limiting, certificate reload without restart, token revocation list, key rotation tooling.
