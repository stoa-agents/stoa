#!/usr/bin/env bash
# Build the container image (default build: every module), probe it as
# scripts/image.sh does, and fail if it is larger than the budget below.
#   scripts/check-image.sh [TAG]       TAG defaults to stoa:size-check
# The Dockerfile has one variant: FEATURES only adds to the default set, so
# there is no separate plain image; the plain build is covered by
# scripts/check-features.sh. IMAGE_MAX_BYTES overrides the budget (to prove the
# check fails). Needs Docker.
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
# The size is the unpacked filesystem (`docker export`), not `docker image inspect`'s Size:
# that one is the compressed size on some Docker storage backends and the unpacked one on
# others (65 MB and 175 MB for the same image), so it cannot carry a budget.
# Budget: first measurement (184.9 MB: distroless/cc, node, the peer bundle and the static
# binary) plus about 10% headroom. Raise it deliberately, in a commit.
MAX_IMAGE_BYTES="${IMAGE_MAX_BYTES:-204000000}"
tag="${1:-stoa:size-check}"
cd "$root"
bash scripts/image.sh "$tag"
cid="$(docker create --entrypoint /unused "$tag")"
trap 'docker rm -f "$cid" >/dev/null 2>&1' EXIT
size="$(docker export "$cid" | wc -c | tr -d ' ')"
echo "check-image: $size bytes, budget $MAX_IMAGE_BYTES"
[ "$size" -le "$MAX_IMAGE_BYTES" ] || { echo "check-image: image exceeds its size budget" >&2; exit 1; }
bash scripts/probe-openbot-image.sh "$tag" --conversation-only
