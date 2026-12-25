#!/usr/bin/env bash
# Clean-machine walkthrough, by script. Needs only Docker.
#   scripts/walkthrough.sh [--self-test]
# 1. runs the README quick start literally (scripts/quickstart.sh: builds the
#    image, starts it, doctor, connect) and removes it again;
# 2. starts the same image with local sign-in on and drives
#    scripts/walkthrough-client.mjs against it: static key, machine client and
#    dynamic client registration with PKCE, one tool call each, result asserted;
# 3. with --self-test, repeats step 2 three times, each time sabotaging one
#    method, and requires a non-zero exit every time.
# Containers, image and volumes are prefixed WALKTHROUGH_PREFIX (default
# stoa-wt-<pid>-) and removed on exit. Exits non-zero on any failure.
set -eu
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
SELF_TEST=0; [ "${1:-}" = "--self-test" ] && SELF_TEST=1
P="${WALKTHROUGH_PREFIX:-stoa-wt-$$-}"
NODE_IMAGE="${NODE_IMAGE:-node:24-bookworm-slim}"
export MSYS_NO_PATHCONV=1
work="$(mktemp -d "${TMPDIR:-/tmp}/walkthrough.XXXXXX")"
cleanup() {
  docker rm -fv "${P}server" >/dev/null 2>&1 || true
  docker image rm "${P}stoa" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

echo "=== README quick start"
QUICKSTART_PREFIX="$P" QUICKSTART_PORT=$((20000 + RANDOM % 20000)) bash scripts/quickstart.sh

echo "=== start the image with local sign-in"
KEY="walkthrough-admin-key-$(date +%s)"
PASS="walkthrough-pass-$(date +%s)"
mkdir -m 755 "$work/secrets"
printf '[{"name":"wt","key_sha256":"%s","scopes":["stoa.admin","knock.send"]}]\n' "$(printf %s "$KEY" | sha256sum | cut -d' ' -f1)" > "$work/secrets/static-keys.json"
chmod 644 "$work/secrets/static-keys.json"
docker run -d --name "${P}server" -v "$work/secrets:/secrets:ro" \
  -e STOA_SECRETS_DIR=/secrets -e STOA_ALLOWED_HOSTS=127.0.0.1 -e STOA_BIND=127.0.0.1:18765 \
  -e STOA_BASE_URL=http://127.0.0.1:18765 -e STOA_LOCAL_AUTH_ENABLED=true \
  "${P}stoa" >/dev/null
up=0
for _ in $(seq 60); do
  docker exec "${P}server" /usr/local/bin/stoa healthcheck >/dev/null 2>&1 && { up=1; break; }
  sleep 1
done
[ "$up" = 1 ] || { echo "walkthrough: the server did not come up" >&2; docker logs "${P}server" >&2 || true; exit 1; }
printf '%s\n' "$PASS" | docker exec -i "${P}server" /usr/local/bin/stoa local-user-add wt-user --scopes knock.send >/dev/null

# The client shares the server's network namespace: it is a loopback client, as
# the sign-in form requires for plain http.
client() { # [VAR=value ...]
  docker run --rm --network "container:${P}server" -v "$root/scripts/walkthrough-client.mjs:/client.mjs:ro" \
    -e WT_BASE=http://127.0.0.1:18765 -e WT_ADMIN_KEY="$KEY" -e WT_USER=wt-user -e WT_PASS="$PASS" \
    "$@" "$NODE_IMAGE" node /client.mjs
}
echo "=== three auth methods"
client || { echo "walkthrough: FAILED" >&2; exit 1; }

if [ "$SELF_TEST" = 1 ]; then
  for m in static machine dcr; do
    echo "=== self-test: sabotage $m"
    if client -e "WT_BREAK=$m" >"$work/out" 2>&1; then
      cat "$work/out"; echo "walkthrough: a sabotaged $m method still passed" >&2; exit 1
    fi
    grep -q '^FAIL' "$work/out" || { cat "$work/out"; echo "walkthrough: sabotage $m failed for the wrong reason" >&2; exit 1; }
    echo "self-test ok: $m failure detected"
  done
fi
echo "walkthrough: OK"
