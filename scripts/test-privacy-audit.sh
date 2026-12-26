#!/usr/bin/env bash
# Tests the attribution rule of scripts/privacy-audit.sh against throwaway repositories, one
# commit each, with --no-remote (no GitHub calls). The same rule scans pull request and issue
# text, so commit messages cover it. Exit 0 when every case behaves as specified.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
AUDIT="$root/scripts/privacy-audit.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fail=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1" >&2; fail=1; }

export GIT_AUTHOR_NAME="Stoa" GIT_AUTHOR_EMAIL="stoa@users.noreply.github.com"
export GIT_COMMITTER_NAME="Stoa" GIT_COMMITTER_EMAIL="stoa@users.noreply.github.com"
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null GIT_TERMINAL_PROMPT=0

# audit_msg NAME MESSAGE clean|finding: one commit with MESSAGE in a fresh repository
audit_msg() {
  local name="$1" msg="$2" want="$3" dir="$T/$1" rc out
  mkdir -p "$dir" && git init -q -b main "$dir" && echo x > "$dir/f.txt" && git -C "$dir" add f.txt || { bad "$name (setup)"; return; }
  git -C "$dir" commit -q -m "$msg" || { bad "$name (commit)"; return; }
  out="$(cd "$dir" && bash "$AUDIT" --no-remote 2>&1)"; rc=$?
  if [ "$want" = clean ]; then
    if [ $rc = 0 ]; then ok "$name: not flagged"; else bad "$name: flagged (exit $rc): $out"; fi
  else
    if [ $rc = 1 ] && printf '%s\n' "$out" | grep -q 'trailer or attribution'; then ok "$name: flagged as attribution"
    else bad "$name: not flagged as attribution (exit $rc): $out"; fi
  fi
}

audit_msg no-match-regenerated "regenerated with stoa reference" clean
audit_msg match-generated-with "Generated with Claude Code" finding
audit_msg match-co-authored-by "Co-Authored-By: X" finding

exit $fail
