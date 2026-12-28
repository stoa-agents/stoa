#!/usr/bin/env bash
# Build the image, run it isolated, probe the auth challenge + healthcheck,
# and report image size and idle memory. Usage: scripts/image.sh [tag]
# Set IMAGE_FEATURES=<cargo features> to build a feature-enabled variant
# (passed as the Dockerfile FEATURES build-arg). Unset (the default for
# local builds) builds the plain opencode-only surface. The reviewed-main
# publish job sets IMAGE_FEATURES=knock,openbot: main releases always
# ship knock and openbot on.
set -euo pipefail
tag="${1:-stoa:check}"
build_args=()
revision="${STOA_GIT_SHA:-}"
if [ -z "$revision" ] && [ -e .git ]; then
  revision="$(git --git-dir=.git rev-parse --verify HEAD 2>/dev/null || true)"
fi
if [ -n "$revision" ]; then
  [[ "$revision" =~ ^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$ ]] || { echo "expected a full Git commit hash" >&2; exit 1; }
  revision=$(printf %s "$revision" | tr 'A-F' 'a-f')
  build_args+=(--build-arg "STOA_GIT_SHA=$revision")
fi
if [ -n "${IMAGE_FEATURES:-}" ]; then
  build_args+=(--build-arg "FEATURES=$IMAGE_FEATURES")
fi
docker build "${build_args[@]}" -t "$tag" .
echo "image size: $(docker image inspect "$tag" --format '{{.Size}}' | numfmt --to=iec) ($(docker image inspect "$tag" --format '{{.Size}}') bytes)"
name="stoa-check-$$"
cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; }
trap cleanup EXIT
docker run -d --name "$name" --network none --read-only \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -e STOA_BASE_URL=https://stoa.example.com \
  -e STOA_ALLOWED_HOSTS=stoa.example.com \
  -e STOA_DATA_DIR=/tmp/data \
  "$tag" >/dev/null
for _ in $(seq 1 30); do
  if docker exec "$name" /usr/local/bin/stoa healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name" /usr/local/bin/stoa healthcheck
version=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/stoa/Cargo.toml | head -1)
actual=$(docker exec "$name" /usr/local/bin/stoa --version)
echo "$actual"
[ "$actual" = "stoa $version (${revision:-unknown})" ] || { echo "unexpected stoa build revision" >&2; exit 1; }
docker exec "$name" /usr/local/bin/stoa check
echo "idle memory: $(docker stats --no-stream --format '{{.MemUsage}}' "$name")"
