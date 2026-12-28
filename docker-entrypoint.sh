#!/usr/bin/env bash
set -euo pipefail

export LOOPHOLE_DATA_DIR="${LOOPHOLE_DATA_DIR:-/data}"
export LOOPHOLE_SUBNET_DIR="${LOOPHOLE_SUBNET_DIR:-${LOOPHOLE_DATA_DIR}/subnet}"
export LOOPHOLE_CRATE_CACHE="${LOOPHOLE_CRATE_CACHE:-${LOOPHOLE_DATA_DIR}/crate-cache}"
export LOOPHOLE_FREENET_SRC="${LOOPHOLE_FREENET_SRC:-${LOOPHOLE_DATA_DIR}/freenet-source}"
export LOOPHOLE_ADDR="${LOOPHOLE_ADDR:-0.0.0.0:${PORT:-8787}}"

mkdir -p "${LOOPHOLE_DATA_DIR}" "${LOOPHOLE_SUBNET_DIR}"

if [ "$#" -gt 0 ]; then
  exec freenet-loophole "$@"
fi

args=()
case "${LOOPHOLE_START_TESTNET:-false}" in
  1|true|TRUE|yes|YES)
    args+=(--testnet --gateways "${LOOPHOLE_GATEWAYS:-1}" --peers "${LOOPHOLE_PEERS:-2}")
    ;;
esac

exec freenet-loophole serve "${args[@]}"
