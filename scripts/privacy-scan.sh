#!/usr/bin/env bash
# Generic privacy scan. Scans staged diff (added lines), staged file names,
# optional commit message file, and branch name against a private deny-list.
# Deny-list: env STOA_DENYLIST, default ~/.stoa-dev/denylist.txt
# Usage: privacy-scan.sh [--dry-run] [--all] [commit-msg-file]
# Use the exit code (0 clean, 1 hit, 2 error); do not pipe it, a pipe hides the status.
# Allowlist: optional scripts/privacy-allowlist.txt (env STOA_ALLOWLIST overrides), lines
# 'relative/path|literal' or '*|literal'; suppressed only if file matches AND line contains literal.
# Output never includes full matched text (6-char masked preview only).
set -u
DRY=0; ALL=0; MSG=""
for a in "$@"; do case "$a" in --dry-run) DRY=1;; --all) ALL=1;; *) MSG="$a";; esac; done
DL="${STOA_DENYLIST:-$HOME/.stoa-dev/denylist.txt}"
[ -f "$DL" ] || { echo "deny-list not found (set STOA_DENYLIST)" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 && PY=python3 || PY=python
command -v "$PY" >/dev/null 2>&1 || { echo "python required" >&2; exit 2; }
BRANCH=$(git rev-parse --abbrev-ref HEAD 2>/dev/null || true)
if [ "$ALL" = 1 ]; then FILES=$(git ls-files); else FILES=$(git diff --cached --name-only --diff-filter=ACMR); fi
AL="${STOA_ALLOWLIST:-$(cd "$(dirname "$0")" && pwd)/privacy-allowlist.txt}"
export AL DL DRY ALL MSG BRANCH FILES
exec "$PY" - <<'PYEOF'
import os, re, subprocess, sys
dl, dry, allm, msg = os.environ["DL"], os.environ["DRY"]=="1", os.environ["ALL"]=="1", os.environ["MSG"]
branch, files = os.environ["BRANCH"], [f for f in os.environ["FILES"].splitlines() if f]
exact, rx = [], []
for l in open(dl, encoding="utf-8", errors="replace").read().splitlines():
    t = l.rstrip("\r")
    if not t.strip() or t.lstrip().startswith("#"): continue
    if t.startswith("re:"):
        # translate PowerShell/.NET inline flags: (?i) is fine in Python at start only
        pat = t[3:]
        try: rx.append(re.compile(pat))
        except re.error:
            pat2 = pat.replace("(?i)", ""); rx.append(re.compile(pat2, re.I))
    else: exact.append(t)
if dry:
    print("mode: " + ("all tracked" if allm else "staged diff"))
    print("files to scan: %d" % len(files)); print("deny-list exact entries: %d" % len(exact))
    print("deny-list regexes: %d" % len(rx))
    print("commit message file: " + (msg or "(none)")); print("branch: scanned"); sys.exit(0)
def mask(s): return s[:6] + "..." if len(s) > 6 else s[:2] + "***"
allow = []
if os.path.isfile(os.environ["AL"]):
    for l in open(os.environ["AL"], encoding="utf-8", errors="replace").read().splitlines():
        t = l.rstrip("\r")
        if not t.strip() or t.lstrip().startswith("#") or "|" not in t: continue
        p, lit = t.split("|", 1)
        if p.strip() and lit: allow.append((p.strip(), lit))
hits = 0
def test(where, text, file=None):
    global hits
    if file and any((p == "*" or p == file) and lit in text for p, lit in allow): return
    low = text.lower()
    for e in exact:
        i = low.find(e.lower())
        if i >= 0: print("%s exact [%s]" % (where, mask(text[i:i+len(e)]))); hits += 1
    for r in rx:
        m = r.search(text)
        if m: print("%s regex [%s]" % (where, mask(m.group(0)))); hits += 1
if branch: test("branch", branch)
for f in files: test(f + " (name)", f)
if msg and os.path.isfile(msg):
    for n, l in enumerate(open(msg, encoding="utf-8", errors="replace").read().splitlines(), 1): test("%s:%d" % (msg, n), l)
if allm:
    for f in files:
        if not os.path.isfile(f): continue
        b = open(f, "rb").read()
        if b"\0" in b[:8000]: continue
        for n, l in enumerate(b.decode("utf-8", "replace").splitlines(), 1): test("%s:%d" % (f, n), l, f)
else:
    out = subprocess.run(["git","diff","--cached","-U0","--no-color","--text"], capture_output=True).stdout.decode("utf-8","replace")
    cur, ln = None, 0
    for l in out.splitlines():
        if l.startswith("+++ "): cur = None if l == "+++ /dev/null" else l[6:]; continue
        if l.startswith("--- ") or l.startswith("diff "): continue
        m = re.match(r"^@@ -\S+ \+(\d+)", l)
        if m: ln = int(m.group(1)); continue
        if l.startswith("+") and cur: test("%s:%d" % (cur, ln), l[1:], cur); ln += 1
if hits: print("privacy-scan: %d hit(s). Commit blocked." % hits); sys.exit(1)
print("privacy-scan: clean")
PYEOF
