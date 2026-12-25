#!/usr/bin/env bash
# The maintainer's promotion of staging to main: a pure fast-forward, never a merge commit.
#
#   scripts/promote.sh [--dry-run]
#
# Run it from a checkout of the repository (Git Bash on Windows, or Linux), as the maintainer
# who may push main. It requires an open pull request with base main and head staging whose head
# is exactly origin/staging, every check on it green (the full `check` plus the light jobs
# privacy-audit and external-hosts), and origin/main to be an ancestor of origin/staging. It runs
# scripts/privacy-audit.sh and scripts/check-external-hosts.sh on the staging tree, then pushes
# origin/staging's commit to main (no force). The pull request closes by itself once main contains
# its head. --dry-run does everything except the push.
# Env: STOA_GH (the gh command, default gh), STOA_PROMOTE_REMOTE (default origin).
set -u
DRY=0
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    *) echo "usage: promote.sh [--dry-run]" >&2; exit 2 ;;
  esac
done

GH="${STOA_GH:-gh}"
REMOTE="${STOA_PROMOTE_REMOTE:-origin}"
scripts="$(cd "$(dirname "$0")" && pwd)"
repo="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "promote: not inside a git checkout" >&2; exit 2; }
cd "$repo" || exit 2

wt=""
cleanup() {
  [ -z "$wt" ] || { git -C "$repo" worktree remove --force "$wt" >/dev/null 2>&1; rm -rf "$wt"; git -C "$repo" worktree prune >/dev/null 2>&1; }
  return 0
}
trap cleanup EXIT
die() { echo "promote: $*" >&2; exit 1; }

echo "promote: staging into main$([ "$DRY" = 1 ] && echo ' (dry run)')"
git fetch --quiet "$REMOTE" "+refs/heads/staging:refs/remotes/$REMOTE/staging" "+refs/heads/main:refs/remotes/$REMOTE/main" \
  || die "cannot fetch staging and main"
staging="$(git rev-parse "refs/remotes/$REMOTE/staging")" || die "no $REMOTE/staging"
main="$(git rev-parse "refs/remotes/$REMOTE/main")" || die "no $REMOTE/main"

prs="$("$GH" pr list --base main --head staging --state open --json number,headRefOid --jq '.[] | "\(.number)\t\(.headRefOid)"')" \
  || die "cannot list pull requests"
[ -n "$prs" ] || die "no open pull request from staging into main; open one and let its checks pass"
[ "$(printf '%s\n' "$prs" | wc -l | tr -d ' ')" = 1 ] || die "more than one open pull request from staging into main"
PR="$(printf '%s' "$prs" | cut -f1)"
head_oid="$(printf '%s' "$prs" | cut -f2 | tr -d '\r')"
PR="${PR%$'\r'}"
echo "promote: pull request #$PR, head $head_oid"
[ "$head_oid" = "$staging" ] \
  || die "#$PR's head ($head_oid) is not $REMOTE/staging ($staging): staging moved after the last full check; let CI pass on #$PR again"

checks="$("$GH" pr checks "$PR" --json name,bucket --jq '.[] | "\(.name)\t\(.bucket)"' 2>/dev/null)"
bad_checks="$(printf '%s\n' "$checks" | awk -F'\t' 'NF >= 2 && $2 != "pass" && $2 != "skipping"')"
green=1
[ -n "$checks" ] && [ -z "$bad_checks" ] || green=0
for job in check privacy-audit external-hosts; do
  printf '%s\n' "$checks" | awk -F'\t' -v j="$job" '$1 ~ ("(^|[ /])" j "$") && $2 == "pass"' | grep -q . || green=0
done
[ "$green" = 1 ] || { printf '%s\n' "$checks" | sed 's/^/  /' >&2; die "checks on #$PR are not all green (check, privacy-audit and external-hosts must pass; pending, failed or missing)"; }

git merge-base --is-ancestor "$main" "$staging" \
  || die "$REMOTE/main ($main) is not an ancestor of $REMOTE/staging ($staging): not a fast-forward; nothing was pushed"

# Run the scans on the staging tree itself, with that tree's own copy of the scripts when it has one.
wt="$(mktemp -d)" || die "cannot create a temporary directory"
git worktree add --quiet --detach "$wt" "$staging" || die "cannot create the temporary worktree"
tool() { if [ -f "$wt/scripts/$1" ]; then echo "$wt/scripts/$1"; else echo "$scripts/$1"; fi; }
(cd "$wt" && bash "$(tool privacy-audit.sh)")
rc=$?; [ $rc = 0 ] || die "privacy-audit.sh failed (exit $rc); nothing was pushed"
(cd "$wt" && bash "$(tool check-external-hosts.sh)")
rc=$?; [ $rc = 0 ] || die "check-external-hosts.sh failed (exit $rc); nothing was pushed"

echo "promote: main $main -> staging $staging is a fast-forward; checks green; scans clean"
if [ "$DRY" = 1 ]; then
  echo "promote: dry run passed; would push $staging to $REMOTE main"
  exit 0
fi

git push "$REMOTE" "$staging:refs/heads/main" || die "push to main was refused (not a fast-forward?); nothing was changed"
echo "promote: main is now $staging"
