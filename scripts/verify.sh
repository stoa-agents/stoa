#!/usr/bin/env bash
# The single verification entry point; CI runs exactly this. Everything builds
# and runs in Docker containers, so the host needs only Docker.
#   scripts/verify.sh                    every stage below, in order
#   scripts/verify.sh --quick            fmt and clippy only
#   scripts/verify.sh --remote HOST      the same on an ssh host with Docker: the tree (tracked and
#                                        untracked-but-not-ignored files, LF line endings) is copied to
#                                        a per-run directory and removed afterwards
#   scripts/verify.sh [--remote HOST] -- CMD...
#                                        run one command in the build container instead of the stages,
#                                        e.g. -- cargo test -p stoa --test knock some_test_name
#   --keep-cache                         with --remote, keep the cargo cache volume
# Stages: fmt, clippy, hosts (scripts/check-external-hosts.sh: every host in a tracked file is
# allowlisted; needs python3 on the host), land (scripts/test-land.sh: the merge script against a
# throwaway bare repo), promote (scripts/test-promote.sh: the same for the promotion script), privacy-audit
# (scripts/test-privacy-audit.sh: the attribution rule on throwaway repos), test, features (scripts/check-features.sh),
# e2e (real-binary knock tests including a two-agent exchange through one knockd),
# reference (generated docs are current), claims (scripts/check-security-claims.sh), peer,
# openbot (opt-in: needs STOA_TEST_OPENBOT_API_URL, _SIGNAL_URL and _TURN_URL, else skipped),
# lint (scripts/lint-services.sh), image (scripts/check-image.sh), walkthrough
# (scripts/walkthrough.sh: README quick start, then three auth methods).
# Every container, image and per-run volume is named stoa-verify-<run id>-*, so a run cannot touch
# anything else on the host. The cargo cache volume stoa-verify-cargo is shared between runs and is
# removed only by the run that created it (remote runs, unless --keep-cache).
# Exits non-zero on any failed stage and prints a summary.
set -u
QUICK=0; REMOTE=""; KEEP=0; CLEANUP=0; DROP=0; CMD=()
while [ $# -gt 0 ]; do
  case "$1" in
    --quick) QUICK=1 ;;
    --keep-cache) KEEP=1 ;;
    --drop-cache) DROP=1 ;;   # internal: remove the cargo volume if this run created it
    --cleanup) CLEANUP=1 ;;   # internal: remove what run STOA_VERIFY_ID left behind
    --remote) shift; REMOTE="${1:?--remote needs an ssh host}" ;;
    --) shift; CMD=("$@"); break ;;
    *) echo "usage: verify.sh [--quick] [--remote HOST [--keep-cache]] [-- CMD...]" >&2; exit 2 ;;
  esac
  shift
done
root="$(cd "$(dirname "$0")/.." && pwd)"
ID="${STOA_VERIFY_ID:-$(date +%H%M%S)$$}"
P="stoa-verify-$ID-"
CARGO_VOLUME=stoa-verify-cargo
OPENBOT_VARS=(STOA_TEST_OPENBOT_API_URL STOA_TEST_OPENBOT_SIGNAL_URL STOA_TEST_OPENBOT_TURN_URL)

cleanup_local() {
  local c i v
  c="$(docker ps -aq --filter "name=$P")"; [ -z "$c" ] || docker rm -fv $c >/dev/null 2>&1
  i="$(docker image ls --format '{{.Repository}}:{{.Tag}}' | grep "^$P" || true)"; [ -z "$i" ] || docker image rm -f $i >/dev/null 2>&1
  docker volume rm "${P}target" >/dev/null 2>&1
  if [ "$DROP" = 1 ] && [ "$KEEP" = 0 ]; then
    v="$(docker volume inspect "$CARGO_VOLUME" --format '{{index .Labels "stoa-verify.owner"}}' 2>/dev/null || true)"
    [ "$v" = "$ID" ] && docker volume rm "$CARGO_VOLUME" >/dev/null 2>&1
  fi
  return 0
}

if [ "$CLEANUP" = 1 ]; then cleanup_local; exit 0; fi

# ---------------------------------------------------------------- remote
if [ -n "$REMOTE" ]; then
  git -C "$root" rev-parse --git-dir >/dev/null 2>&1 || { echo "verify.sh --remote: needs a git checkout (it copies the files git knows, plus new unignored ones)" >&2; exit 2; }
  dir="\$HOME/.cache/stoa-verify/$ID"
  fwd=""; for v in "${OPENBOT_VARS[@]}"; do [ -n "${!v:-}" ] && fwd="$fwd $v=$(printf %q "${!v}")"; done
  flags=""; [ "$QUICK" = 1 ] && flags="--quick"
  cmd=""; [ ${#CMD[@]} -gt 0 ] && cmd="-- $(printf '%q ' "${CMD[@]}")"
  list="$(mktemp)"
  trap 'rm -f "$list"' EXIT
  git -C "$root" ls-files -z --cached --others --exclude-standard | while IFS= read -r -d '' f; do
    [ -e "$root/$f" ] && printf '%s\0' "$f"
  done > "$list"
  remote_cleanup() {
    ssh "$REMOTE" "cd $dir 2>/dev/null && STOA_VERIFY_ID=$ID bash scripts/verify.sh --cleanup --drop-cache $([ "$KEEP" = 1 ] && echo --keep-cache); cd; rm -rf $dir; rmdir \$HOME/.cache/stoa-verify 2>/dev/null; true" >/dev/null 2>&1
  }
  trap 'remote_cleanup; rm -f "$list"; exit 130' INT TERM
  # Text files are normalized to LF on arrival (CRLF checkouts break shell and awk).
  tar -C "$root" --null -T "$list" -cf - |
    ssh "$REMOTE" "rm -rf $dir && mkdir -p $dir && cd $dir && tar -xf - &&
      { grep -rIlZ \"\$(printf '\\r')\" . | xargs -0 -r sed -i 's/\\r\$//'; true; }" || { remote_cleanup; exit 1; }
  ssh "$REMOTE" "cd $dir && STOA_VERIFY_ID=$ID$fwd bash scripts/verify.sh --drop-cache $([ "$KEEP" = 1 ] && echo --keep-cache) $flags $cmd"; rc=$?
  remote_cleanup
  exit $rc
fi

# ---------------------------------------------------------------- local
RUST_IMAGE="${RUST_IMAGE:-rust:1.89-slim-bookworm}"
NODE_IMAGE="${NODE_IMAGE:-node:24-bookworm-slim}"
export MSYS_NO_PATHCONV=1
src="$root"; command -v cygpath >/dev/null 2>&1 && src="$(cygpath -m "$root")"
log="$(mktemp)"; trap 'rm -f "$log"; cleanup_local' EXIT

# Tool images (root only at build time; cached by Docker). /cache and /target are writable by any user.
docker build -q -t "${P}rust" - >/dev/null <<DF || exit 1
FROM $RUST_IMAGE
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends build-essential pkg-config cmake libssl-dev procps \
 && rustup component add rustfmt clippy && mkdir -m 1777 /cache /target
DF
docker build -q -t "${P}node" - >/dev/null <<DF || exit 1
FROM $NODE_IMAGE
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends patch && mkdir -m 1777 /cache
DF
docker volume inspect "$CARGO_VOLUME" >/dev/null 2>&1 || docker volume create --label "stoa-verify.owner=$ID" "$CARGO_VOLUME" >/dev/null
docker volume create "${P}target" >/dev/null

# Copy the read-only source, normalizing text files to LF, then work in the copy.
copy='mkdir -p /tmp/work && tar -C /src --exclude=./target --exclude=./.git --exclude=node_modules -cf - . | tar -C /tmp/work -xf - && cd /tmp/work && { grep -rIlZ "$(printf "\r")" . | xargs -0 -r sed -i "s/\r\$//"; true; }'
declare -a names results
openbot_env=(); for v in "${OPENBOT_VARS[@]}"; do openbot_env+=(-e "$v"); done
record() { names+=("$1"); results+=("$2"); }
run() { # name, image, script
  local name="$1" image="$2" script="$3" rc
  echo "=== $name"
  set -o pipefail
  docker run --rm --name "${P}$name" --user "$(id -u):$(id -g)" -v "$src:/src:ro" \
    -v "$CARGO_VOLUME:/cache" -v "${P}target:/target" "${openbot_env[@]}" \
    -e HOME=/tmp -e CARGO_HOME=/cache/cargo -e CARGO_TARGET_DIR=/target "$image" bash -ec "$script" 2>&1 | tee "$log"
  rc=$?
  set +o pipefail
  if [ $rc = 0 ]; then
    if grep -q '^SKIPPED' "$log"; then record "$name" SKIP; else record "$name" PASS; fi
  else record "$name" FAIL; fi
}
host() { # name, command...   (stages that drive Docker themselves)
  local name="$1"; shift
  echo "=== $name"
  if (cd "$root" && "$@"); then record "$name" PASS; else record "$name" FAIL; fi
}

if [ ${#CMD[@]} -gt 0 ]; then
  run "cmd" "${P}rust" "$copy && $(printf '%q ' "${CMD[@]}")"
  [ "${results[0]}" = FAIL ] && exit 1
  exit 0
fi

run "fmt" "${P}rust" "$copy && cargo fmt --all --check"
run "clippy" "${P}rust" "$copy && cargo clippy --locked --workspace --all-targets --all-features -- -D warnings"
if [ "$QUICK" = 0 ]; then
  host "hosts" bash scripts/check-external-hosts.sh --self-test
  host "land" bash scripts/test-land.sh
  host "promote" bash scripts/test-promote.sh
  host "privacy-audit" bash scripts/test-privacy-audit.sh
  # knockd's process tests need ps (procps, in the image). e2e_ tests are their own stage.
  run "test" "${P}rust" "$copy && cargo test --locked --workspace --all-features -- --skip e2e_"
  run "features" "${P}rust" "$copy && bash scripts/check-features.sh"
  run "e2e" "${P}rust" "$copy && cargo test --locked -p stoa --test e2e_knock -- --show-output"
  run "reference" "${P}rust" "$copy && cargo run --locked -q -p stoa -- reference > /tmp/reference.md && diff -u docs/reference.md /tmp/reference.md"
  run "claims" "${P}rust" "$copy && bash scripts/check-security-claims.sh --self-test"
  # The debug build tree is the largest thing a run makes; the image stages need the disk (CI runners are small).
  docker volume rm "${P}target" >/dev/null 2>&1
  run "peer" "${P}node" "$copy && bash scripts/test-build-peer-bundle.sh && bash scripts/peer-install.sh && node scripts/test-peer-turn-credentials.mjs && node scripts/test-peer-conversation-tolerance.mjs && node scripts/test-peer-conversation-paging.mjs && node scripts/test-peer-endpoints.mjs && node scripts/test-peer-endpoints-transform.mjs"
  run "openbot" "${P}node" "$copy && { [ -z \"\${STOA_TEST_OPENBOT_API_URL:-}\" ] || bash scripts/peer-install.sh; } && node scripts/test-openbot-optin.mjs"
  host "lint" env LINT_TOOL_IMAGE="${P}lint" bash -c 'bash scripts/lint-services.sh && bash scripts/lint-services.sh --self-test'
  host "image" bash scripts/check-image.sh "${P}image:check"
  host "walkthrough" env WALKTHROUGH_PREFIX="${P}wt-" bash scripts/walkthrough.sh --self-test
fi

echo; echo "=== summary"
rc=0
for i in "${!names[@]}"; do
  printf '%-12s %s\n' "${names[$i]}" "${results[$i]}"
  [ "${results[$i]}" = FAIL ] && rc=1
done
exit $rc
