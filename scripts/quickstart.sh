#!/usr/bin/env bash
case "$(head -n1 "$0")" in *$'\r') d="$(cd "$(dirname "$0")" && pwd)"; t="$(mktemp)"; tr -d '\r' < "$0" > "$t"; QS_SCRIPT_DIR="$d" exec bash "$t" "$@";; esac # CRLF checkouts: re-run an LF copy of this file
# Run the README quick start literally, then clean up after it.
#   scripts/quickstart.sh          needs Docker; builds the image as `stoa`
# The block is the fenced sh block right after the `<!-- quickstart -->`
# marker in README.md. Editing it into something that does not run fails this
# script, and so the CI job that calls it. The block includes `stoa doctor` and
# runs under `bash -e`, so a failing doctor fails the script.
# To share a Docker host, set QUICKSTART_PREFIX (prepended to the container,
# volume and image names) and QUICKSTART_PORT (host port); unset, the block
# runs exactly as written.
set -eu
root="$(cd "${QS_SCRIPT_DIR:-$(dirname "$0")}/.." && pwd)"
cd "$root"
prefix="${QUICKSTART_PREFIX:-}"
port="${QUICKSTART_PORT:-18765}"
block="$(tr -d '\r' < README.md | awk '
  /^<!-- quickstart -->$/ { armed = 1; next }
  armed && /^```sh$/ { inside = 1; next }
  inside && /^```$/ { exit }
  inside { print }
')"
[ -n "$block" ] || { echo "quickstart.sh: no quick-start block in README.md" >&2; exit 2; }
if [ -n "$prefix" ] || [ "$port" != 18765 ]; then
  block="$(printf '%s\n' "$block" | sed \
    -e "s/-t stoa \./-t ${prefix}stoa ./" \
    -e "s/--name stoa /--name ${prefix}stoa /" \
    -e "s/-v stoa-data:/-v ${prefix}stoa-data:/" \
    -e "s/ stoa\$/ ${prefix}stoa/" \
    -e "s/docker exec stoa /docker exec ${prefix}stoa /" \
    -e "s/127\.0\.0\.1:18765:18765/127.0.0.1:${port}:@CONTAINER@/" \
    -e "s/127\.0\.0\.1:18765/127.0.0.1:${port}/g" \
    -e "s/@CONTAINER@/18765/")"
fi
# The block uses a container name and a volume (`stoa`, `stoa-data`, plus the
# prefix). Never remove ones that were there before this script started.
if docker container inspect "${prefix}stoa" >/dev/null 2>&1 || docker volume inspect "${prefix}stoa-data" >/dev/null 2>&1 \
  || [ -e "$root/secrets" ]; then
  echo "quickstart.sh: a container or volume named ${prefix}stoa/${prefix}stoa-data, or ./secrets, already exists; remove it first" >&2
  exit 2
fi
cleanup() {
  docker rm -fv "${prefix}stoa" >/dev/null 2>&1 || true
  docker volume rm "${prefix}stoa-data" >/dev/null 2>&1 || true
  rm -rf "$root/secrets"
}
trap cleanup EXIT
export MSYS_NO_PATHCONV=1
# Literally: every line of the block, in order, stopping at the first failure.
bash -eu -o pipefail -c "$block"
echo "quickstart.sh: README quick start ran" >&2
