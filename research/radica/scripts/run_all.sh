#!/usr/bin/env bash
# Run every Radica audit repro against the real WASM / real JS modules.
# Requires: private freenet node on 127.0.0.1:7531 (see ../README.md), Node 24,
# /home/maciej/radica with ui/node_modules, and (for repro_dm_room_acl.mjs) work/powgen built.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! (exec 3<>/dev/tcp/127.0.0.1/7531) 2>/dev/null; then
  echo "ERROR: no private node on 127.0.0.1:7531. Start one per README.md (never use 7509)." >&2
  exit 1
fi
exec 3>&- || true

if [ ! -x work/powgen/target/release/powgen ]; then
  echo "== building work/powgen (offline) =="
  (cd work/powgen && CARGO_NET_OFFLINE=true cargo build --release --offline)
fi

echo "== FDA-R-01: @handle oracle timestamp race =="
node scripts/repro_handles_oracle.mjs

echo "== FDA-R-04 / FDA-R-05: feed legacy profile (disproof) + comment replay + PoW bypass =="
node --experimental-strip-types scripts/repro_feed_legacy.mjs

echo "== FDA-R-03: shared-log fill with free legacy entries =="
node scripts/repro_shared_log_fill.mjs

echo "== FDA-R-02: future-dated first PUT / update divergence + comment-cap lock =="
node scripts/repro_future_divergence.mjs

echo "== FDA-R-06: DM/room ACL + real-message eviction (grinds 9,999 PoW entries, ~50 s) =="
node scripts/repro_dm_room_acl.mjs

echo "== FDA-R-07: private-room takeover / key substitution =="
node --experimental-strip-types scripts/repro_room_takeover.mjs

echo
echo "Done. Evidence written under evidence/. See ../FINDINGS.md."
