#!/usr/bin/env bash
# Tests scripts/promote.sh against a throwaway local bare repository and a fake `gh`.
# Nothing here touches a real remote. Exit 0 when every case behaves as specified.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
PROMOTE="$root/scripts/promote.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

NEUTRAL_NAME="Stoa"; NEUTRAL_EMAIL="stoa@users.noreply.github.com"
export GIT_AUTHOR_NAME="$NEUTRAL_NAME" GIT_AUTHOR_EMAIL="$NEUTRAL_EMAIL" GIT_COMMITTER_NAME="$NEUTRAL_NAME" GIT_COMMITTER_EMAIL="$NEUTRAL_EMAIL"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0

# A fake gh: `pr list` prints $T/pr/prs (number<TAB>headRefOid lines), `pr checks` prints $T/pr/checks
# (name<TAB>bucket lines), as the --json --jq forms do.
mkdir -p "$T/bin" "$T/pr"
cat > "$T/bin/gh" <<'FAKE'
#!/usr/bin/env bash
d="$(dirname "$0")/../pr"
case "$1 $2" in
  "pr list") case "$*" in *--base*) cat "$d/prs"; exit 0 ;; *) exit 1 ;; esac ;;   # the audit's own pr list (CI has a token) must see gh as unavailable
  "pr checks") cat "$d/checks"; exit 0 ;;
  *) exit 1 ;;   # anything else (repo view, api): unavailable, so the audit skips its GitHub part
esac
FAKE
chmod +x "$T/bin/gh"
export PATH="$T/bin:$PATH"

GREEN='check\tpass\nprivacy-audit\tpass\nexternal-hosts\tpass\n'
setup() { # origin.git with main behind staging by two commits; a fake open promotion PR on staging's tip
  rm -rf "$T/origin.git" "$T/work" "$T/pr"/*
  git init -q --bare -b main "$T/origin.git"
  git clone -q "$T/origin.git" "$T/work" 2>/dev/null
  (
    cd "$T/work" || exit 1
    git checkout -q -b main
    echo base > a.txt; git add a.txt; git commit -q -m "base"
    git push -q origin main
    git checkout -q -b staging
    echo one > b.txt; git add b.txt; git commit -q -m "one"
    echo two >> b.txt; git add b.txt; git commit -q -m "two"
    git push -q origin staging
  ) || { echo "setup failed" >&2; exit 2; }
  printf '7\t%s\n' "$(git -C "$T/origin.git" rev-parse refs/heads/staging)" > "$T/pr/prs"
  printf "$GREEN" > "$T/pr/checks"
}
promote() { (cd "$T/work" && bash "$PROMOTE" "$@") >"$T/out" 2>&1; local r=$?; [ $r = 0 ] || sed 's/^/  | /' "$T/out" >&2; return $r; }
sha() { git -C "$T/origin.git" rev-parse "refs/heads/$1"; }
worktrees() { git -C "$T/work" worktree list | wc -l | tr -d ' '; }

# 1. dry run: passes, pushes nothing
setup; main_before="$(sha main)"
promote --dry-run; rc=$?
check "dry run succeeds" "[ $rc = 0 ]"
check "dry run leaves main alone" "[ \"\$(sha main)\" = \"$main_before\" ]"
check "dry run leaves no worktree" "[ \"\$(worktrees)\" = 1 ]"

# 2. real promotion: main fast-forwards to exactly staging's tip
setup; main_before="$(sha main)"; staging_tip="$(sha staging)"
promote; rc=$?
check "real promotion succeeds" "[ $rc = 0 ]"
check "main is exactly staging's tip" "[ \"\$(sha main)\" = \"$staging_tip\" ]"
check "main advanced as a fast-forward (old tip is an ancestor, no merge commit)" "git -C $T/origin.git merge-base --is-ancestor $main_before $staging_tip && [ -z \"\$(git -C $T/origin.git rev-list --merges $main_before..main)\" ]"
check "no worktree left" "[ \"\$(worktrees)\" = 1 ]"

# 3. refusals leave main untouched
refuse() { # name, expected message fragment
  local want="$2"
  check "$1: refused" "[ $rc != 0 ]"
  check "$1: main unchanged" "[ \"\$(sha main)\" = \"$main_before\" ]"
  check "$1: says why" "grep -q -- \"$want\" \"$T/out\""
  check "$1: no worktree left" "[ \"\$(worktrees)\" = 1 ]"
}
setup; main_before="$(sha main)"; printf 'check\tfail\nprivacy-audit\tpass\nexternal-hosts\tpass\n' > "$T/pr/checks"; promote; rc=$?; refuse "failing full check" "not all green"
setup; main_before="$(sha main)"; printf 'check\tpending\nprivacy-audit\tpass\nexternal-hosts\tpass\n' > "$T/pr/checks"; promote; rc=$?; refuse "pending full check" "not all green"
setup; main_before="$(sha main)"; printf 'privacy-audit\tpass\nexternal-hosts\tpass\n' > "$T/pr/checks"; promote; rc=$?; refuse "full check missing" "not all green"
setup; main_before="$(sha main)"; printf 'check\tpass\nexternal-hosts\tpass\n' > "$T/pr/checks"; promote; rc=$?; refuse "light check missing" "not all green"
setup; main_before="$(sha main)"; : > "$T/pr/checks"; promote; rc=$?; refuse "no checks at all" "not all green"

setup; main_before="$(sha main)"
( cd "$T/work" && git checkout -q main && echo hotfix > h.txt && git add h.txt && git commit -q -m "direct to main" && git push -q origin main )
main_before="$(sha main)"; promote; rc=$?; refuse "not a fast-forward" "not a fast-forward"

setup; main_before="$(sha main)"; printf '7\t%s\n' "$(sha main)" > "$T/pr/prs"; promote; rc=$?; refuse "wrong head sha" "is not origin/staging"

setup; main_before="$(sha main)"; : > "$T/pr/prs"; promote; rc=$?; refuse "no open promotion PR" "no open pull request"

# usage error
(cd "$T/work" && bash "$PROMOTE" --bogus >/dev/null 2>&1); check "an unknown argument is a usage error" "[ $? = 2 ]"

[ $fail = 0 ] && echo "promote tests: all passed" || echo "promote tests: FAILED" >&2
exit $fail
