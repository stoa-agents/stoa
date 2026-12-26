#!/usr/bin/env bash
# Regenerate the vendored OpenBot peer runtime under peer/ from the
# OpenBot peer bundle build (from the peer packaging project's mcp/
# directory). That build pins everything that matters: upstream openbot tag
# + commit and Bun version in release.mjs, node-datachannel 0.33.6 enforced
# by its packager. Requires: a checkout of that project, node, and the exact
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

# Local patches to the vendored runtime (peer/patches/) are ours, not the
# upstream build's: preserve them across the regeneration and reapply afterwards.
# Dropping one silently reintroduces the bug it fixes (TURN credentials not reaching the polyfill).
if [ -d "$repo/peer/patches" ]; then
  cp -r "$repo/peer/patches" "$work/patches"
fi

rm -rf "$repo/peer"
mkdir -p "$repo/peer"
cp "$work/package/.build/openbot-peer.mjs" "$repo/peer/openbot-peer.mjs"
cp -r "$work/package/node_modules" "$repo/peer/node_modules"
cp "$work/package/UPSTREAM" "$repo/peer/UPSTREAM"

if [ -d "$work/patches" ]; then
  mkdir -p "$repo/peer/patches"
  cp -r "$work/patches/." "$repo/peer/patches/"
  for p in "$repo"/peer/patches/*.patch; do
    [ -e "$p" ] || continue
    echo "applying local peer patch: $p"
    patch -p1 -d "$repo" < "$p"
  done
fi

# Endpoints come from deployment config, not built-in literals: structural
# transform (no host names); fails the build unless every substitution lands.
node "$repo/scripts/peer-endpoints-transform.mjs" "$repo/peer/openbot-peer.mjs"

printf 'self-test' | node "$repo/peer/openbot-peer.mjs" | grep -F '"ready":true' >/dev/null
node "$repo/scripts/test-peer-turn-credentials.mjs" >/dev/null
node "$repo/scripts/test-peer-conversation-tolerance.mjs" >/dev/null
node "$repo/scripts/test-peer-conversation-paging.mjs" >/dev/null
node "$repo/scripts/test-peer-endpoints.mjs" >/dev/null
node "$repo/scripts/test-peer-endpoints-transform.mjs" >/dev/null
echo "peer bundle regenerated from upstream $(cat "$repo/peer/UPSTREAM")"
