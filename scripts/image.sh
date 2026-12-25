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
docker exec "$name" /usr/local/bin/stoa check
echo "idle memory: $(docker stats --no-stream --format '{{.MemUsage}}' "$name")"
