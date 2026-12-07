#!/usr/bin/env bash
# End-to-end mcp-guard demo. Generates keys at runtime in a temp dir,
# runs three scripted agent scenarios through the proxy, then verifies the
# audit log and shows that tampering is detected. Nothing here touches the
# network or executes the "shell" tool.
set -euo pipefail
cd "$(dirname "$0")/.."

BIN=./bin
mkdir -p "$BIN"
go build -o "$BIN/mcp-guard" ./cmd/mcp-guard
go build -o "$BIN/toy-mcp-server" ./cmd/toy-mcp-server
go build -o "$BIN/demo-agent" ./cmd/demo-agent

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
LOG="$WORK/audit.jsonl"
POLICY=examples/policies/demo.yaml
PROXY=("$BIN/mcp-guard" proxy --policy "$POLICY" --pubkey "$WORK/keys/signing.pub" --audit-log "$LOG" -- "$BIN/toy-mcp-server" --root examples/sandbox)

banner() { printf '\n==== %s ====\n' "$1"; }

banner "Generate a runtime signing key and short-lived agent tokens"
"$BIN/mcp-guard" keygen --out "$WORK/keys" 2>&1 | sed "s#$WORK#\$TMP#g"
DOCS_TOKEN="$("$BIN/mcp-guard" token --key "$WORK/keys/signing.key" --agent docs-agent --ttl 5m)"
OPS_TOKEN="$("$BIN/mcp-guard" token --key "$WORK/keys/signing.key" --agent ops-agent --ttl 5m)"
"$BIN/mcp-guard" keygen --out "$WORK/rogue" >/dev/null 2>&1
FORGED_TOKEN="$("$BIN/mcp-guard" token --key "$WORK/rogue/signing.key" --agent docs-agent --ttl 5m)"
echo "issued tokens for docs-agent and ops-agent (5 minute TTL); tokens are not printed"

banner "Scenario 1: docs-agent reads a page with a hidden prompt injection"
MCP_GUARD_TOKEN="$DOCS_TOKEN" "$BIN/demo-agent" --scenario docs -- "${PROXY[@]}" 2>/dev/null

banner "Scenario 2: ops-agent uses run_shell behind the human-approval hook"
MCP_GUARD_TOKEN="$OPS_TOKEN" "$BIN/demo-agent" --scenario ops -- "${PROXY[@]}" 2>/dev/null

banner "Scenario 3: token signed by an unknown key (forged identity)"
MCP_GUARD_TOKEN="$FORGED_TOKEN" "$BIN/demo-agent" --scenario forged -- "${PROXY[@]}" 2>/dev/null

banner "Audit log: decisions recorded (last field = rule)"
python3 - "$LOG" <<'PY' 2>/dev/null || jq -r '.event | select(.method=="tools/call") | [.agent,.tool,.decision,.rule] | @tsv' "$LOG"
import json, sys
for line in open(sys.argv[1]):
    e = json.loads(line)
    ev = e["event"]
    if ev.get("method") == "tools/call":
        print(f'#{e["seq"]:>3}  {ev.get("agent") or "-":<11} {ev.get("tool",""):<11} {ev["decision"]:<15} {ev["rule"]}')
PY

banner "verify-log on the untouched audit log"
"$BIN/mcp-guard" verify-log "$LOG" | sed -E 's/head [0-9a-f]{64}/head <sha256>/'

banner "Tamper with one entry (flip a deny to allow) and verify again"
TAMPERED="$WORK/audit-tampered.jsonl"
sed '0,/"decision":"deny"/s//"decision":"allow"/' "$LOG" > "$TAMPERED"
set +e
"$BIN/mcp-guard" verify-log "$TAMPERED"
echo "verify-log exit code: $? (non-zero = tampering detected)"
set -e

banner "Policy dry-run from CI: mcp-guard check"
"$BIN/mcp-guard" check --policy "$POLICY" --agent docs-agent --tool read_file --args '{"path":"/sandbox/docs/a.md"}'
"$BIN/mcp-guard" check --policy "$POLICY" --agent docs-agent --tool run_shell --args '{"command":"id"}' || echo "(exit $? = denied)"
