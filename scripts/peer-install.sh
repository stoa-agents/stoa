#!/usr/bin/env bash
# Install the vendored OpenBot peer's runtime npm dependencies into
# peer/node_modules (untracked) from peer/package-lock.json, then apply the
# local node-datachannel patch(es) in peer/patches/. Idempotent: safe to
# re-run; an already-patched tree is detected and left alone.
#
# Usage: scripts/peer-install.sh
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"

(cd "$repo/peer" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund)

shopt -s nullglob
for p in "$repo"/peer/patches/node-datachannel-*.patch; do
  if patch -p1 -d "$repo" --dry-run -R -s < "$p" >/dev/null 2>&1; then
    echo "peer patch already applied: $(basename "$p")"
  else
    patch -p1 -d "$repo" --forward < "$p"
    echo "peer patch applied: $(basename "$p")"
  fi
done
