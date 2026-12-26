#!/usr/bin/env bash
# Build the vendored subagent-net `subnet` binary (hub + node + CLI) used as the
# autonomous-agent runtime sidecar. Default features are disabled so the heavy
# web UI and fastembed tool router are not built; the hub store is SQLite.
set -euo pipefail
cd "$(dirname "$0")/.."
profile="debug"
if [ "${1:-}" = "release" ] || [ "${1:-}" = "--release" ]; then profile="release"; fi
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/subnet-vendor}"
export RUSTC_WRAPPER="${RUSTC_WRAPPER:-}"
args=(build --manifest-path vendor/subagent-net/Cargo.toml -p subnet --no-default-features --locked)
if [ "$profile" = "release" ]; then args+=(--release); fi
cargo "${args[@]}"
bin="$CARGO_TARGET_DIR/$profile/subnet"
echo "built: $bin"
cp -f "$bin" target/subnet 2>/dev/null || true
