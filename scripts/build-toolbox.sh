#!/usr/bin/env bash
# Build the Nix FHS toolbox used as the read-only rootfs for every agent tool
# sandbox. Pass --arg freenetBin /path --arg fdevBin /path if your binaries are
# not at the defaults in nix/toolbox/default.nix.
set -euo pipefail
cd "$(dirname "$0")/.."
nix-build nix/toolbox -o nix/toolbox/result "$@"
ls -l nix/toolbox/result/rootfs nix/toolbox/result/manifest.json
