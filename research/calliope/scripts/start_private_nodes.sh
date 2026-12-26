#!/usr/bin/env bash
# Start two PRIVATE local-only Freenet nodes for on-node confirmation.
# Never touches the live node on 7509 or the network; both are `freenet local`.
set -euo pipefail
BASE="$(cd "$(dirname "$0")/.." && pwd)"
for n in 1 2; do
  mkdir -p "$BASE/private/node$n"/{data,config,log}
done
freenet local --ws-api-port 7535 --network-port 31375 \
  --data-dir "$BASE/private/node1/data" --config-dir "$BASE/private/node1/config" \
  --log-dir "$BASE/private/node1/log" --skip-load-from-network \
  > "$BASE/private/node1/out.log" 2>&1 &
freenet local --ws-api-port 7536 --network-port 31376 \
  --data-dir "$BASE/private/node2/data" --config-dir "$BASE/private/node2/config" \
  --log-dir "$BASE/private/node2/log" --skip-load-from-network \
  > "$BASE/private/node2/out.log" 2>&1 &
echo "started private nodes on ws 7535/7536 (net 31375/31376); wait for HTTP 200"
