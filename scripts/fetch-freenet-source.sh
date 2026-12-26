#!/usr/bin/env bash
# Fetch/update the latest Freenet source (freenet/freenet-core) for read-only
# reference inside agent tool sandboxes (mounted at /freenet-src, reported by the
# get_freenet_source_path tool). Default target: data/freenet-source (gitignored).
# Override with LOOPHOLE_FREENET_SRC or $1.
set -euo pipefail
cd "$(dirname "$0")/.."
dest="${1:-${LOOPHOLE_FREENET_SRC:-$PWD/data/freenet-source}}"
repo="${LOOPHOLE_FREENET_REPO:-https://github.com/freenet/freenet-core.git}"
mkdir -p "$(dirname "$dest")"
if [ -d "$dest/.git" ]; then
  echo "updating $dest from $repo"
  git -C "$dest" remote set-url origin "$repo" 2>/dev/null || true
  git -C "$dest" fetch --depth 1 origin main
  git -C "$dest" checkout -q FETCH_HEAD
else
  echo "cloning $dest from $repo"
  rm -rf "$dest"
  git clone --depth 1 --single-branch --branch main "$repo" "$dest"
fi
echo "commit: $(git -C "$dest" rev-parse HEAD)"
echo "date:   $(git -C "$dest" log -1 --format=%cI)"
echo "subject: $(git -C "$dest" log -1 --format=%s)"
