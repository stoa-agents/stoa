#!/usr/bin/env bash
# Tests scripts/land.sh against a throwaway local bare repository and a fake `gh`.
# Nothing here touches a real remote. Exit 0 when every case behaves as specified.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
LAND="$root/scripts/land.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

NEUTRAL_NAME="Stoa"; NEUTRAL_EMAIL="stoa@users.noreply.github.com"
export GIT_AUTHOR_NAME="$NEUTRAL_NAME" GIT_AUTHOR_EMAIL="$NEUTRAL_EMAIL" GIT_COMMITTER_NAME="$NEUTRAL_NAME" GIT_COMMITTER_EMAIL="$NEUTRAL_EMAIL"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0

# A fake gh: state lives in files under $T/pr, calls that change the PR are logged.
mkdir -p "$T/bin" "$T/pr"
cat > "$T/bin/gh" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")/../pr"
case "$1 $2" in
  "pr view") f="$5"; [ -f "$d/$f" ] && { cat "$d/$f"; exit 0; } || exit 1 ;;
  "pr checks") cat "$d/checks"; exit 0 ;;   # name<TAB>bucket lines, as --json name,bucket --jq prints them
  "pr comment") echo "comment $3 $*" >> "$d/log"; exit 0 ;;
  "pr close") echo "close $3" >> "$d/log"; exit 0 ;;
  *) exit 1 ;;   # anything else (repo view, api): unavailable, so the audit skips its GitHub part
esac
FAKE
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH"

setup() { # builds origin.git, work/ with staging + a feature branch; sets the fake PR
  rm -rf "$T/origin.git" "$T/work" "$T/pr"/*
  git init -q --bare -b staging "$T/origin.git"
  git clone -q "$T/origin.git" "$T/work" 2>/dev/null
  (
    cd "$T/work" || exit 1
    git checkout -q -b staging
    echo base > a.txt; git add a.txt; git commit -q -m "base"
    git push -q origin staging
    git checkout -q -b feat/one
    echo one > b.txt; git add b.txt; git commit -q -m "first commit on the branch"
    echo two >> b.txt; git add b.txt; git commit -q -m "second commit on the branch"
    git push -q origin feat/one
    git checkout -q staging
  ) || { echo "setup failed" >&2; exit 2; }
  printf 'OPEN' > "$T/pr/state"; printf 'staging' > "$T/pr/baseRefName"; printf 'feat/one' > "$T/pr/headRefName"
  git -C "$T/work" rev-parse origin/feat/one > "$T/pr/headRefOid"
  printf 'false' > "$T/pr/isCrossRepository"; printf 'Add b.txt' > "$T/pr/title"; printf 'privacy-audit\tpass\nexternal-hosts\tpass\n' > "$T/pr/checks"
}
land() { (cd "$T/work" && bash "$LAND" "$@") >"$T/out" 2>&1; }
staging_sha() { git -C "$T/origin.git" rev-parse refs/heads/staging; }
worktrees() { git -C "$T/work" worktree list | wc -l | tr -d ' '; }

# 1. dry run: passes, publishes nothing
setup; before="$(staging_sha)"
land --dry-run 1; rc=$?
check "dry run succeeds" "[ $rc = 0 ]"
check "dry run leaves staging alone" "[ \"\$(staging_sha)\" = \"$before\" ]"
check "dry run does not touch the pull request" "[ ! -f \"$T/pr/log\" ]"
check "dry run leaves no worktree or temp ref" "[ \"\$(worktrees)\" = 1 ] && [ -z \"\$(git -C $T/work for-each-ref refs/heads/land-tmp-*)\" ]"

# 2. real run
setup; before="$(staging_sha)"
head_tree="$(git -C "$T/work" rev-parse 'origin/feat/one^{tree}')"
land 1; rc=$?
after="$(staging_sha)"
check "real run succeeds" "[ $rc = 0 ]"
check "staging advanced by exactly one commit on top of the old tip" "[ \"\$(git -C $T/origin.git rev-parse $after^)\" = \"$before\" ]"
check "squash tree equals the pull request head tree" "[ \"\$(git -C $T/origin.git rev-parse $after^{tree})\" = \"$head_tree\" ]"
check "subject is the PR title, no trailers" "[ \"\$(git -C $T/origin.git log -1 --format=%B $after)\" = 'Add b.txt' ]"
check "author and committer are the neutral identity" "[ \"\$(git -C $T/origin.git log -1 --format='%an <%ae>|%cn <%ce>' $after)\" = '$NEUTRAL_NAME <$NEUTRAL_EMAIL>|$NEUTRAL_NAME <$NEUTRAL_EMAIL>' ]"
check "the comment and close were issued" "grep -q '^comment' \"$T/pr/log\" && grep -q '^close 1' \"$T/pr/log\""
check "the remote branch was deleted" "! git -C $T/origin.git rev-parse -q --verify refs/heads/feat/one >/dev/null"
check "no worktree or temp ref left behind" "[ \"\$(worktrees)\" = 1 ] && [ -z \"\$(git -C $T/work for-each-ref refs/heads/land-tmp-*)\" ]"

# 3. refusals leave staging untouched
refuse() { # name, expected message fragment
  local want="$2"
  check "$1: refused" "[ $rc != 0 ]"
  check "$1: staging unchanged" "[ \"\$(staging_sha)\" = \"$before\" ]"
  check "$1: says why" "grep -q -- \"$want\" \"$T/out\""
  check "$1: no worktree left" "[ \"\$(worktrees)\" = 1 ]"
}
setup; before="$(staging_sha)"; printf 'privacy-audit\tfail\nexternal-hosts\tpass\n' > "$T/pr/checks"; land 1; rc=$?; refuse "failing checks" "not all green"
setup; before="$(staging_sha)"; printf 'privacy-audit\tpass\nexternal-hosts\tpending\n' > "$T/pr/checks"; land 1; rc=$?; refuse "pending checks" "not all green"
setup; before="$(staging_sha)"; printf 'privacy-audit\tpass\n' > "$T/pr/checks"; land 1; rc=$?; refuse "a light check missing" "not all green"
setup; before="$(staging_sha)"; : > "$T/pr/checks"; land 1; rc=$?; refuse "no checks at all" "not all green"
setup; before="$(staging_sha)"; printf 'privacy-audit\tpass\nexternal-hosts\tpass\ncheck\tfail\n' > "$T/pr/checks"; land 1; rc=$?; refuse "a failing heavy check" "not all green"
# the heavy check is not expected on a PR into staging: light jobs alone are enough (every setup above), and extra passing or skipped checks are fine
setup; printf 'privacy-audit\tpass\nexternal-hosts\tpass\ncheck\tskipping\n' > "$T/pr/checks"; land --dry-run 1; rc=$?
check "a skipped extra check does not block" "[ $rc = 0 ]"
setup; before="$(staging_sha)"; printf 'CLOSED' > "$T/pr/state"; land 1; rc=$?; refuse "closed PR" "not OPEN"
setup; before="$(staging_sha)"; printf 'main' > "$T/pr/baseRefName"; land 1; rc=$?; refuse "wrong base" "not staging"
setup; before="$(staging_sha)"; git -C "$T/work" rev-parse origin/staging > "$T/pr/headRefOid"; land 1; rc=$?; refuse "branch moved after GitHub's head" "moved after"

# staging moved after the branch was cut
setup
( cd "$T/work" && git checkout -q staging && echo more > c.txt && git add c.txt && git commit -q -m "other work" && git push -q origin staging )
before="$(staging_sha)"; land 1; rc=$?; refuse "staging moved" "merge origin/staging into feat/one"

# a token-shaped string in the result (assembled at run time so this file holds none)
leak="ghp_$(printf 'a%.0s' $(seq 1 36))"
setup; before="$(staging_sha)"
( cd "$T/work" && git checkout -q feat/one && echo "contains $leak here" > leak.txt && git add leak.txt && git commit -q -m "leak" && git push -q origin feat/one && git checkout -q staging )
git -C "$T/work" rev-parse origin/feat/one > "$T/pr/headRefOid"
land 1; rc=$?; refuse "token-shaped string" "privacy-scan.sh --all failed"
check "token-shaped string: the matched text is masked in the output" "! grep -q \"$leak\" \"$T/out\""

# a non-neutral commit identity on the branch is caught by the audit
setup; before="$(staging_sha)"
( cd "$T/work" && git checkout -q feat/one && echo x > d.txt && git add d.txt \
  && GIT_AUTHOR_NAME=Someone GIT_AUTHOR_EMAIL=someone@users.noreply.github.com git commit -q -m "other author" && git push -q origin feat/one && git checkout -q staging )
git -C "$T/work" rev-parse origin/feat/one > "$T/pr/headRefOid"
land 1; rc=$?; refuse "non-neutral identity" "privacy-audit.sh failed"

# usage errors
(cd "$T/work" && bash "$LAND" >/dev/null 2>&1); check "no argument is a usage error" "[ $? = 2 ]"
(cd "$T/work" && bash "$LAND" abc >/dev/null 2>&1); check "a non-number is a usage error" "[ $? = 2 ]"

[ $fail = 0 ] && echo "land tests: all passed" || echo "land tests: FAILED" >&2
exit $fail
