#!/usr/bin/env bash
# Regenerate the vendored OpenBot peer runtime under peer/ from the
# OpenBot peer bundle build (from the peer packaging project's mcp/
# directory). That build pins everything that matters: upstream openbot tag
# + commit and Bun version in release.mjs, node-datachannel 0.33.6 enforced
# by its packager. Requires: a checkout of that project, node, npm, patch and the exact
# Bun version release.mjs demands (it refuses any other).
#
# Usage: scripts/build-peer-bundle.sh /path/to/peer-source
set -euo pipefail
src="${1:?usage: build-peer-bundle.sh /path/to/peer-source}"
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

(cd "$src/mcp" && node build.mjs)
(cd "$src/mcp" && node package.mjs "$work/package")

# Build in a scratch tree. The packager may already patch its native
# dependencies. Use the lockfile and TURN patch that Stoa actually ships.
mkdir -p "$work/peer" "$work/scripts"
cp "$repo/peer/package.json" "$repo/peer/package-lock.json" "$work/peer/"
cp -r "$repo/peer/patches" "$work/peer/"
cp "$work/package/.build/openbot-peer.mjs" "$work/peer/"
cp "$work/package/UPSTREAM" "$work/peer/"
cp "$repo/scripts/peer-install.sh" "$work/scripts/"

for p in "$work"/peer/patches/*.patch; do
  [ -e "$p" ] || continue
  case "${p##*/}" in node-datachannel-*) continue ;; esac
  echo "applying local peer patch: $p"
  patch --batch --forward -p1 -d "$work" < "$p"
done

export OPENBOT_PEER_DIR="$work/peer"
node "$repo/scripts/peer-endpoints-transform.mjs" "$work/peer/openbot-peer.mjs"
bash "$work/scripts/peer-install.sh"
printf 'self-test' | node "$work/peer/openbot-peer.mjs" | grep -F '"ready":true' >/dev/null
node "$repo/scripts/test-peer-turn-credentials.mjs" >/dev/null
node "$repo/scripts/test-peer-conversation-tolerance.mjs" >/dev/null
node "$repo/scripts/test-peer-conversation-paging.mjs" >/dev/null
node "$repo/scripts/test-peer-endpoints.mjs" >/dev/null
node "$repo/scripts/test-peer-endpoints-transform.mjs" >/dev/null

# Publish only the validated bundle and pin. Keep the manifests, patches
# and local installation untouched, including on a failed build.
cp "$work/peer/openbot-peer.mjs" "$work/peer/UPSTREAM" "$repo/peer/"
echo "peer bundle regenerated from upstream $(cat "$repo/peer/UPSTREAM")"
