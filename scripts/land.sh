#!/usr/bin/env bash
# The maintainer's local, neutral merge of a pull request into staging.
#
#   scripts/land.sh [--dry-run] <pr-number>
#
# Run it from a checkout of the repository (Git Bash on Windows, or Linux). It requires the
# pull request to be open, based on staging, with the light CI checks (privacy-audit, external-hosts) green and no other check failing or pending; squashes the PR head
# onto origin/staging in a temporary worktree as `Stoa <stoa@users.noreply.github.com>` (the PR
# title as the subject, no trailers); runs scripts/privacy-scan.sh --all and
# scripts/privacy-audit.sh on the result; verifies the squash commit's tree equals the PR
# head's tree; then pushes it to origin staging (fast-forward only), comments on and closes
# the PR and deletes its branch. --dry-run does everything except the push and the PR changes.
# Any failed step aborts before anything is published. If staging moved after the PR's last CI
# run, merge staging into the branch first and let CI pass again.
# Env: STOA_GH (the gh command, default gh), STOA_LAND_REMOTE (default origin).
set -u
DRY=0; PR=""
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    -*) echo "usage: land.sh [--dry-run] <pr-number>" >&2; exit 2 ;;
    *) [ -z "$PR" ] && PR="$a" || { echo "usage: land.sh [--dry-run] <pr-number>" >&2; exit 2; } ;;
  esac
done
case "$PR" in ''|*[!0-9]*) echo "usage: land.sh [--dry-run] <pr-number>" >&2; exit 2 ;; esac

GH="${STOA_GH:-gh}"
REMOTE="${STOA_LAND_REMOTE:-origin}"
NAME="Stoa"; EMAIL="stoa@users.noreply.github.com"
scripts="$(cd "$(dirname "$0")" && pwd)"
repo="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "land: not inside a git checkout" >&2; exit 2; }
cd "$repo" || exit 2

wt=""; tmpref=""; emptyhooks=""
cleanup() {
  [ -z "$wt" ] || { git -C "$repo" worktree remove --force "$wt" >/dev/null 2>&1; rm -rf "$wt"; git -C "$repo" worktree prune >/dev/null 2>&1; }
  [ -z "$tmpref" ] || git -C "$repo" update-ref -d "$tmpref" >/dev/null 2>&1
  [ -z "$emptyhooks" ] || rm -rf "$emptyhooks"
  return 0
}
trap cleanup EXIT
die() { echo "land: $*" >&2; exit 1; }
field() { "$GH" pr view "$PR" --json "$1" --jq ".$1"; }

echo "land: pull request #$PR$([ "$DRY" = 1 ] && echo ' (dry run)')"
git fetch --quiet "$REMOTE" "+refs/heads/staging:refs/remotes/$REMOTE/staging" || die "cannot fetch staging"

state="$(field state)" || die "cannot read the pull request"
base="$(field baseRefName)" || die "cannot read the pull request"
branch="$(field headRefName)" || die "cannot read the pull request"
head_oid="$(field headRefOid)" || die "cannot read the pull request"
cross="$(field isCrossRepository)" || die "cannot read the pull request"
title="$(field title)" || die "cannot read the pull request"
[ "$state" = OPEN ] || die "#$PR is $state, not OPEN"
[ "$base" = staging ] || die "#$PR targets $base, not staging"
[ -n "$title" ] || die "#$PR has an empty title"
case "$branch" in main|staging|'') die "refusing head branch '$branch'" ;; esac

# Pull requests into staging run only the light checks (privacy-audit, external-hosts); the full
# verify runs on the promotion pull request. Require both light jobs to have passed and every
# check that does exist to be passing or skipped.
checks="$("$GH" pr checks "$PR" --json name,bucket --jq '.[] | "\(.name)\t\(.bucket)"' 2>/dev/null)"
bad_checks="$(printf '%s\n' "$checks" | awk -F'\t' 'NF >= 2 && $2 != "pass" && $2 != "skipping"')"
[ -n "$checks" ] && [ -z "$bad_checks" ] \
  && printf '%s\n' "$checks" | awk -F'\t' '$1 ~ /(^|[ \/])privacy-audit$/ && $2 == "pass"' | grep -q . \
  && printf '%s\n' "$checks" | awk -F'\t' '$1 ~ /(^|[ \/])external-hosts$/ && $2 == "pass"' | grep -q . \
  || { printf '%s\n' "$checks" | sed 's/^/  /' >&2; die "CI checks are not all green (the light checks privacy-audit and external-hosts must pass; pending, failed or missing)"; }

if [ "$cross" = true ]; then
  git fetch --quiet "$REMOTE" "+refs/pull/$PR/head:refs/remotes/$REMOTE/pull/$PR" || die "cannot fetch the pull request head"
  fetched="$(git rev-parse "refs/remotes/$REMOTE/pull/$PR")"
else
  git fetch --quiet "$REMOTE" "+refs/heads/$branch:refs/remotes/$REMOTE/$branch" || die "cannot fetch branch $branch"
  fetched="$(git rev-parse "refs/remotes/$REMOTE/$branch")"
fi
[ "$fetched" = "$head_oid" ] || die "the branch moved after GitHub reported its head ($head_oid vs $fetched); wait for CI on the new head"
staging="$(git rev-parse "refs/remotes/$REMOTE/staging")"
git merge-base --is-ancestor "$staging" "$head_oid" \
  || die "staging has moved since this branch's last CI run: merge origin/staging into $branch, push, wait for CI to pass, then run land.sh again"
head_tree="$(git rev-parse "$head_oid^{tree}")"

wt="$(mktemp -d)" || die "cannot create a temporary directory"
git worktree add --quiet --detach "$wt" "$staging" || die "cannot create the temporary worktree"
emptyhooks="$(mktemp -d)"   # the scans below run explicitly; repo hooks must not alter this commit
(
  cd "$wt" || exit 1
  git merge --squash --quiet "$head_oid" >/dev/null || { echo "land: merge --squash did not apply cleanly" >&2; exit 1; }
  git diff --cached --quiet && { echo "land: nothing to land (no change against staging)" >&2; exit 1; }
  printf '%s\n' "$title" > "$emptyhooks/msg"
  GIT_AUTHOR_NAME="$NAME" GIT_AUTHOR_EMAIL="$EMAIL" GIT_COMMITTER_NAME="$NAME" GIT_COMMITTER_EMAIL="$EMAIL" \
    git -c core.hooksPath="$emptyhooks" -c commit.gpgsign=false -c user.name="$NAME" -c user.email="$EMAIL" \
    commit --quiet --cleanup=verbatim -F "$emptyhooks/msg"
) || die "could not create the squash commit"
sha="$(git -C "$wt" rev-parse HEAD)"

[ "$(git -C "$wt" rev-parse "$sha^{tree}")" = "$head_tree" ] \
  || die "the squash commit's tree differs from the pull request head's tree: nothing was published"
[ "$(git -C "$wt" log -1 --format='%an <%ae>|%cn <%ce>')" = "$NAME <$EMAIL>|$NAME <$EMAIL>" ] || die "unexpected commit identity"

# The audit reads refs, so give the new commit a temporary local one.
tmpref="refs/heads/land-tmp-$$"
git update-ref "$tmpref" "$sha"
(cd "$wt" && bash "$scripts/privacy-scan.sh" --all)
rc=$?; [ $rc = 0 ] || die "privacy-scan.sh --all failed (exit $rc); nothing was published"
(cd "$wt" && bash "$scripts/privacy-audit.sh")
rc=$?; [ $rc = 0 ] || die "privacy-audit.sh failed (exit $rc); nothing was published"

echo "land: squash commit $sha (tree $head_tree = PR head tree)"
if [ "$DRY" = 1 ]; then
  echo "land: dry run passed; would push $sha to $REMOTE staging, comment on and close #$PR$([ "$cross" = true ] || echo ", delete $branch")"
  exit 0
fi

git push --quiet "$REMOTE" "$sha:refs/heads/staging" || die "push to staging was refused (not a fast-forward?); nothing was changed on the pull request"
echo "land: staging is now $sha"
"$GH" pr comment "$PR" --body "Landed on staging as $sha." >/dev/null || echo "land: warning: could not comment on #$PR" >&2
"$GH" pr close "$PR" >/dev/null || echo "land: warning: could not close #$PR" >&2
if [ "$cross" != true ]; then
  git push --quiet "$REMOTE" --delete "$branch" || echo "land: warning: could not delete branch $branch" >&2
fi
echo "land: done"
