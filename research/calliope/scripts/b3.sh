#!/usr/bin/env bash
# blake3 helper (rust blake3 1.8.9, built offline from scripts/b3cli). Reads stdin or files.
exec "$(cd "$(dirname "$0")" && pwd)/b3cli-bin" "$@"
