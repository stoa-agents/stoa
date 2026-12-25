#!/usr/bin/env bash
# A security claim without a test fails the build. Wraps the one mechanism in
# crates/stoa/tests/docs.rs (every claim in docs/security.md must cite an
# existing `test:<target>::<name>`); there is no second parser.
#   scripts/check-security-claims.sh              check docs/security.md
#   scripts/check-security-claims.sh --self-test  also prove it fails on a claim with no citation,
#                                                 a misspelled test name and a citation to nothing
# Needs cargo (verify.sh runs it in the build container). Exits non-zero on any problem.
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root" || exit 2
run() { cargo test --locked -p stoa --test docs every_security_claim_cites_an_existing_test "$@"; }

run || exit 1
[ "${1:-}" = "--self-test" ] || exit 0

tmp="$(mktemp -d "${TMPDIR:-/tmp}/security-claims.XXXXXX")" || exit 2
trap 'rm -rf "$tmp"' EXIT
doc="$root/docs/security.md"
rc=0
expect_fail() { # description, doctored file
  if STOA_SECURITY_DOC="$2" run >/dev/null 2>&1; then
    echo "self-test: accepted: $1" >&2; rc=1
  else
    echo "self-test ok: rejected $1"
  fi
}
add_claim() { # line, out
  awk -v line="$1" '{ print } /^## Claims/ && !done { print ""; print line; done = 1 }' "$doc" > "$2"
}
add_claim '- A claim that cites nothing.' "$tmp/none.md"
expect_fail "a claim without a test reference" "$tmp/none.md"
add_claim '- A claim with a typo. `test:integration::no_such_test_exists_here`' "$tmp/typo.md"
expect_fail "a citation naming a test that does not exist" "$tmp/typo.md"
# Misspell one real citation: append a character to the first cited test name.
sed '0,/`test:\([a-z_]*\)::\([a-z0-9_]*\)`/s//`test:\1::\2x`/' "$doc" > "$tmp/misspelled.md"
cmp -s "$doc" "$tmp/misspelled.md" && { echo "self-test: could not misspell a citation" >&2; rc=1; }
expect_fail "a misspelled real citation" "$tmp/misspelled.md"
exit $rc
