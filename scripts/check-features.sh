#!/usr/bin/env bash
# Feature-matrix build check: every supported feature combination of the
# server must compile (tests included), and the module-less build must pass its
# tests. The default build has every module; `--no-default-features` is the
# plain build. Needs cargo (verify.sh runs it in the build container).
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 2
# Keep in step with [features] in crates/stoa/Cargo.toml: this list is checked below.
FEATURES=(knock openbot muse instabox krino feedback)
declared="$(awk '/^\[features\]/{f=1;next} /^\[/{f=0} f && /^[a-z]+ *=/ {print $1}' crates/stoa/Cargo.toml | grep -vx default | sort | tr '\n' ' ')"
listed="$(printf '%s\n' "${FEATURES[@]}" | sort | tr '\n' ' ')"
[ "$declared" = "$listed" ] || { echo "check-features: FEATURES is out of date; Cargo.toml declares: $declared" >&2; exit 1; }
rc=0
step() { echo "--- $*"; "$@" || { echo "FAILED: $*" >&2; rc=1; }; }
step cargo check --locked -p stoa --all-targets
step cargo check --locked -p stoa --all-targets --no-default-features
for f in "${FEATURES[@]}"; do
  step cargo check --locked -p stoa --all-targets --no-default-features --features "$f"
done
step cargo test --locked -p stoa --no-default-features -- --skip e2e_
exit $rc
