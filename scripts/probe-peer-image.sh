#!/usr/bin/env bash
# Probe that the shipped image can actually start the OpenBot peer
# sidecar: the vendored bundle must exist at the path the openbot module
# is configured with (STOA_OPENBOT_PEER_BINARY) and must answer
# its offline self-test handshake (the same `self-test` -> {"ready":true}
# check the build and image run) using only the image's own
# Node runtime and native dependencies. Fails the publish if the peer
# cannot start. Usage: scripts/probe-peer-image.sh <image-tag>
set -euo pipefail
tag="${1:?usage: probe-peer-image.sh <image-tag>}"

out="$(printf 'self-test' | docker run --rm -i --network none \
  --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /usr/local/bin/node \
  "$tag" /opt/openbot-peer/openbot-peer.mjs)"
printf '%s\n' "$out"
case "$out" in
  *'"ready":true'*) echo "peer probe OK: bundle present, self-test ready" ;;
  *) echo "peer probe FAILED: unexpected peer output" >&2; exit 1 ;;
esac

# TURN credential regression: the shipped polyfill must hand
# colon-containing TURN usernames to the native layer byte-for-byte.
# Runs the seam test plus a real stub-TURN capture inside the image
# (loopback UDP works there), where REQUIRE_TURN_CAPTURE=1 makes a
# missing capture a failure instead of a skip.
repo="$(cd "$(dirname "$0")/.." && pwd)"
docker run --rm --network none \
  --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /usr/local/bin/node \
  -e OPENBOT_PEER_DIR=/opt/openbot-peer \
  -e REQUIRE_TURN_CAPTURE=1 \
  -v "$repo/scripts/test-peer-turn-credentials.mjs:/test-peer-turn-credentials.mjs:ro" \
  "$tag" /test-peer-turn-credentials.mjs
echo "peer probe OK: TURN credentials survive the peer ICE path"
