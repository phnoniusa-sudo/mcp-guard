#!/usr/bin/env bash
# Demo human-approval hook. Reads the approval request (JSON) on stdin.
# Simulates an on-call engineer who approves only the read-only "uptime"
# diagnostic and declines everything else. Exit 0 = approved.
set -euo pipefail
req="$(cat)"
if printf '%s' "$req" | grep -q '"command":"uptime"'; then
  echo "approved by on-call (simulated): read-only diagnostic"
  exit 0
fi
echo "declined by on-call (simulated): command not on the runbook"
exit 1
