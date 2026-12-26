#!/usr/bin/env bash
# Reproduce all direct-WASM and private-node evidence under research/calliope/.
# Direct-WASM probes need only Node + Python 3 + openssl + the built scripts/b3cli-bin.
# Node probes additionally need two private local nodes (scripts/start_private_nodes.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
python3 scripts/probe_thread.py
python3 scripts/probe_board.py
# Sandbox-adapted: the on-node probes run when CALLIOPE_NODE_PORTS is set to two
# lab testnet WS ports (see fixtures.md and /workspace/testnet.json); otherwise
# the host defaults 7535/7536 are checked for HTTP.
if [ -n "${CALLIOPE_NODE_PORTS:-}" ] || { curl -s -m 2 -o /dev/null http://127.0.0.1:7535/ && curl -s -m 2 -o /dev/null http://127.0.0.1:7536/; }; then
  python3 scripts/node_probes.py
else
  echo "no target nodes (set CALLIOPE_NODE_PORTS=port1,port2 or start private nodes 7535/7536); skipping node_probes.py" >&2
fi
