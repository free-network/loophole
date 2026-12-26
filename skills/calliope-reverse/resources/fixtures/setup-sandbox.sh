#!/usr/bin/env bash
# Assemble a writable copy of the Calliope reverse fixtures under
# /workspace/calliope-run so the bundled probe scripts (adapted from
# research/calliope/scripts) run unchanged inside an agent sandbox.
#
# Usage (inside sandbox_exec):
#   bash /skills/calliope-reverse/resources/fixtures/setup-sandbox.sh
#   export CALLIOPE_ROOT=/workspace/calliope-run
#   cd "$CALLIOPE_ROOT/freenet-loophole/research/calliope"
#   python3 scripts/probe_board.py
#   python3 scripts/probe_thread.py
#
# For on-node probes, use the run's target lab testnet (its relay-reachable WS
# ports are in /workspace/testnet.json; it must not already host the probe
# instances). tools.testnet_create starts an EXTRA testnet that is not
# automatically in the run relay. Then:
#   export CALLIOPE_NODE_PORTS=port0,port1
#   python3 scripts/node_probes.py
#
# The scripts never talk to :7509. They only need the sandbox's node/python3,
# the bundled b3cli-bin and openssl. All generated evidence lands under
# $CALLIOPE_ROOT/freenet-loophole/research/calliope/evidence/.
set -euo pipefail

SRC="$(cd "$(dirname "$0")" && pwd)"      # .../resources/fixtures
RES="$(cd "$SRC/.." && pwd)"              # .../resources
DEST="${1:-/workspace/calliope-run}"

mkdir -p "$DEST"/freenet-loophole/research/calliope/{scripts,keys,evidence,private} \
         "$DEST"/analysis/board/tests \
         "$DEST"/tools \
         "$DEST"/target-contract/site/contracts

# scripts + keys + harness + cbor
cp -a "$RES/scripts/." "$DEST/freenet-loophole/research/calliope/scripts/"
cp -a "$RES/keys/." "$DEST/freenet-loophole/research/calliope/keys/"
cp -a "$RES/harness/harness.mjs" "$DEST/analysis/board/tests/harness.mjs"
cp -a "$RES/harness/cbor.py" "$DEST/tools/cbor.py"

# Calliope WASM (canonical copies: assets/contracts/*.wasm)
cp -a "$RES/fixtures/wasm/calliope_board.wasm" \
      "$RES/fixtures/wasm/calliope_thread.wasm" \
      "$RES/fixtures/wasm/freepic_blob.wasm" \
      "$RES/fixtures/wasm/calliope_web.wasm" \
      "$DEST/target-contract/site/contracts/"
cp -a "$RES/fixtures/wasm/calliope_web.wasm" "$DEST/target-contract/web_container_contract.wasm"

# real state/params fixtures, named exactly as target-contract/ on the host
cp -a "$RES/fixtures/states/calliope_board_general.params" "$DEST/target-contract/board_general_params.bin"
cp -a "$RES/fixtures/states/calliope_board_general.state"  "$DEST/target-contract/board_general.state"
cp -a "$RES/fixtures/states/calliope_thread_3rS9sW.params" "$DEST/target-contract/thread_params.bin"
cp -a "$RES/fixtures/states/calliope_thread_3rS9sW.state"  "$DEST/target-contract/thread_3rS9sW.state"
cp -a "$RES/fixtures/states/freepic_blob1.params"          "$DEST/target-contract/blob1_params.bin"
cp -a "$RES/fixtures/states/freepic_blob1.state"           "$DEST/target-contract/blob1.state"
# verified web-container params: real 32-byte ed25519 verifying key
# (ba30a13e...; source target-contract/params.bin). `assets/states/calliope_web.params`
# now holds the same key (commit 668f5eb); the host-only
# target-contract/web_pub_params.bin still holds the old probe key — don't use it.
cp -a "$RES/fixtures/states/calliope_web.params"           "$DEST/target-contract/params.bin"
cp -a "$RES/fixtures/states/calliope_web.state"            "$DEST/target-contract/state.bin"
cp -a "$RES/fixtures/web/web_tampered.state"               "$DEST/target-contract/web_tampered.state"
cp -a "$RES/fixtures/web/web_v0.state"                     "$DEST/target-contract/web_v0.state"
cp -a "$RES/fixtures/app.js"                               "$DEST/target-contract/site/app.js"
# tiny blob summary fixtures used by the blob control probes
printf '\x01' > "$DEST/target-contract/blob_summary1.bin"
: > "$DEST/target-contract/blob_summary_empty.bin"

chmod +x "$DEST/freenet-loophole/research/calliope/scripts/"*.sh \
         "$DEST/freenet-loophole/research/calliope/scripts/b3cli-bin" 2>/dev/null || true

cat <<EOF
Calliope fixtures assembled at: $DEST

Direct-WASM probes (no node needed):
  export CALLIOPE_ROOT=$DEST
  cd "\$CALLIOPE_ROOT/freenet-loophole/research/calliope"
  python3 scripts/probe_board.py
  python3 scripts/probe_thread.py
  # evidence -> \$CALLIOPE_ROOT/freenet-loophole/research/calliope/evidence/{board,thread}

On-node probes (run's target lab testnet, fresh enough to host no probe instances; never :7509):
  # read the run target's node ws ports from /workspace/testnet.json
  export CALLIOPE_NODE_PORTS=port0,port1
  python3 scripts/node_probes.py

Web-container controls:
  BOARD_WASM=$DEST/target-contract/web_container_contract.wasm \\
    node $DEST/analysis/board/tests/harness.mjs validate \\
    $DEST/target-contract/params.bin $DEST/target-contract/state.bin
  # -> {"kind":0,...} Valid; web_tampered.state -> Signature verification failed;
  #    web_v0.state -> Invalid.
EOF
