#!/usr/bin/env bash
# Validate the knockd service examples instead of just describing them.
#   scripts/lint-services.sh [DIR]   lint DIR (default crates/knockd/examples)
#   scripts/lint-services.sh --self-test
#                                    prove the lint fails when a required key
#                                    or a valid unit is broken
# Needs Docker. systemd-analyze and xmllint come from a small prebuilt tool image, built once per run and reused for every check (LINT_TOOL_IMAGE names it), not installed on each run.
# The plist is also `plutil -lint`ed where plutil exists. Exits non-zero on any problem.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
BASE_IMAGE="${LINT_IMAGE:-debian:bookworm-slim}"
TOOL_IMAGE="${LINT_TOOL_IMAGE:-stoa-lint-tools-$$}"
tool_ready=0
# The tool image is built on first use and reused after that; one we named
# ourselves is removed on exit (a caller-named one is the caller's to remove).
ensure_tool_image() {
  [ "$tool_ready" = 1 ] && return 0
  docker build -q -t "$TOOL_IMAGE" - >/dev/null <<DF || return 1
FROM $BASE_IMAGE
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends systemd libxml2-utils && rm -rf /var/lib/apt/lists/*
DF
  tool_ready=1
  [ -n "${LINT_TOOL_IMAGE:-}" ] || trap 'docker image rm -f "$TOOL_IMAGE" >/dev/null 2>&1' EXIT
}

# Keys a working service definition must have; systemd-analyze and xmllint
# alone would accept a file without them.
UNIT_KEYS=(ExecStart= Restart= WantedBy=)
PLIST_KEYS=(Label ProgramArguments RunAtLoad KeepAlive)

check_keys() { # dir
  local dir="$1" rc=0 k
  for k in "${UNIT_KEYS[@]}"; do
    grep -q "^$k" "$dir/knockd.service" || { echo "knockd.service: missing $k" >&2; rc=1; }
  done
  for k in "${PLIST_KEYS[@]}"; do
    grep -q "<key>$k</key>" "$dir/example.knockd.plist" || { echo "example.knockd.plist: missing key $k" >&2; rc=1; }
  done
  return $rc
}

lint_dir() { # dir
  local dir="$1"
  [ -f "$dir/knockd.service" ] && [ -f "$dir/example.knockd.plist" ] || { echo "lint-services: $dir lacks the examples" >&2; return 1; }
  check_keys "$dir" || return 1
  if command -v plutil >/dev/null 2>&1; then plutil -lint "$dir/example.knockd.plist" || return 1; fi
  # The unit is verified as systemd would load it; the binary it names must
  # exist for `verify`, so a stub stands in at the same path.
  local bin
  bin="$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$dir/knockd.service" | head -n1)"
  ensure_tool_image || return 1
  docker run --rm -v "$dir:/u:ro" -e BIN="$bin" "$TOOL_IMAGE" bash -c '
    set -e
    mkdir -p "$(dirname "$BIN")" /w
    printf "#!/bin/sh\n" > "$BIN" && chmod +x "$BIN"
    cp /u/knockd.service /w/
    cd /w
    systemd-analyze verify knockd.service
    xmllint --noout /u/example.knockd.plist
  '
}

self_test() {
  local src="$root/crates/knockd/examples" tmp rc=0 k
  tmp="$(mktemp -d "${TMPDIR:-/tmp}/lint-services.XXXXXX")" || return 1
  trap 'rm -rf "$tmp"' RETURN
  expect_fail() { # description
    if lint_dir "$tmp/m" >/dev/null 2>&1; then echo "self-test: lint accepted: $1" >&2; rc=1; else echo "self-test ok: rejected $1"; fi
  }
  for k in "${UNIT_KEYS[@]}"; do
    rm -rf "$tmp/m"; cp -r "$src" "$tmp/m"
    sed -i.bak "/^$k/d" "$tmp/m/knockd.service"
    expect_fail "unit without $k"
  done
  for k in "${PLIST_KEYS[@]}"; do
    rm -rf "$tmp/m"; cp -r "$src" "$tmp/m"
    sed -i.bak "/<key>$k<\/key>/d" "$tmp/m/example.knockd.plist"
    expect_fail "plist without $k"
  done
  rm -rf "$tmp/m"; cp -r "$src" "$tmp/m"
  sed -i.bak 's|^ExecStart=/|ExecStart=|' "$tmp/m/knockd.service"
  expect_fail "unit with a relative ExecStart="
  return $rc
}

case "${1:-}" in
  --self-test) self_test ;;
  -h|--help) sed -n '2,10p' "$0" ;;
  *) lint_dir "$(cd "${1:-$root/crates/knockd/examples}" && pwd)" ;;
esac
