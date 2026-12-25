#!/usr/bin/env bash
# Whole-repository privacy audit: everything that would become public if the
# repository were. Complements scripts/privacy-scan.sh (which checks one change).
#
#   scripts/privacy-audit.sh [--no-remote]
#
# Checks, on every local branch, remote-tracking branch and tag:
#   - file content of every blob reachable from them (history included) and file names
#   - branch and tag names
#   - commit author and committer: only the neutral identity is allowed
#   - commit messages: no trailers, no generated-with or co-author lines
# and, through `gh` for the repository's open and closed pull requests and issues:
#   - titles, bodies and comments
# Exit 0 clean, 1 on any finding, 2 on an error (missing tool, no deny-list in strict mode).
#
# Deny-list: env STOA_DENYLIST, default ~/.stoa-dev/denylist.txt (exact lines, or
# 're:' regexes). It never lives in a repository. When it is absent (CI) only the
# public-safe checks run: identities, trailers, token shapes, private keys, personal
# paths and stray e-mail addresses. Set STOA_AUDIT_STRICT=1 to make a missing
# deny-list an error. Set STOA_AUDIT_REQUIRE_GH=1 to make an unreachable GitHub API an
# error (CI does); otherwise that part is skipped with a notice. --no-remote skips it.
# The allowlist scripts/privacy-allowlist.txt ('path|literal') applies to file content;
# 'commit:<sha prefix>|reason' accepts a commit identity that cannot be changed (a commit
# kept by GitHub for a closed pull request) and is listed in the output.
# Output never includes the full matched text (6-character masked preview only).
set -u
REMOTE=1
for a in "$@"; do case "$a" in --no-remote) REMOTE=0 ;; *) echo "usage: privacy-audit.sh [--no-remote]" >&2; exit 2 ;; esac; done
command -v git >/dev/null 2>&1 || { echo "git required" >&2; exit 2; }
command -v python3 >/dev/null 2>&1 && PY=python3 || PY=python
command -v "$PY" >/dev/null 2>&1 || { echo "python required" >&2; exit 2; }
root="$(git rev-parse --show-toplevel 2>/dev/null)" || { echo "not a git checkout" >&2; exit 2; }
DL="${STOA_DENYLIST:-$HOME/.stoa-dev/denylist.txt}"
if [ ! -f "$DL" ]; then
  [ "${STOA_AUDIT_STRICT:-0}" = 1 ] && { echo "deny-list not found (set STOA_DENYLIST)" >&2; exit 2; }
  DL=""
fi
export DL REMOTE root
export AL="${STOA_ALLOWLIST:-$root/scripts/privacy-allowlist.txt}"
cd "$root" || exit 2
exec "$PY" - <<'PYEOF'
import json, os, re, subprocess, sys

NEUTRAL = "Stoa <stoa@users.noreply.github.com>"
root, dl, al = os.environ["root"], os.environ["DL"], os.environ["AL"]
remote = os.environ["REMOTE"] == "1"
require_gh = os.environ.get("STOA_AUDIT_REQUIRE_GH") == "1"

def git(*args, raw=False):
    p = subprocess.run(["git", *args], capture_output=True)
    if p.returncode != 0:
        sys.stderr.write("git %s failed: %s\n" % (" ".join(args[:2]), p.stderr.decode("utf-8", "replace").strip()))
        sys.exit(2)
    return p.stdout if raw else p.stdout.decode("utf-8", "replace")

# ---- rules --------------------------------------------------------------
exact, rx = [], []
if dl:
    for l in open(dl, encoding="utf-8", errors="replace").read().splitlines():
        t = l.rstrip("\r")
        if not t.strip() or t.lstrip().startswith("#"): continue
        if t.startswith("re:"):
            pat = t[3:]
            try: rx.append(re.compile(pat))
            except re.error: rx.append(re.compile(pat.replace("(?i)", ""), re.I))
        else: exact.append(t)

TOKEN_SHAPES = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"sk-[A-Za-z0-9]{32,}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)\b[a-z]:\\users\\(?!public\b|default\b)[a-z0-9._-]+\\"),
    re.compile(r"/Users/(?!Shared\b)[A-Za-z0-9._-]+/"),
]
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
EMAIL_OK = re.compile(r"(?i)(^|\.)(users\.noreply\.github\.com|example\.(com|org|net|invalid)|[a-z]+\.invalid|[a-z]+\.test|localhost)$")
TRAILER = re.compile(r"^\s*[A-Za-z][A-Za-z-]*:\s.*<[^<>\s]+@[^<>\s]+>\s*$")
ATTRIBUTION = re.compile(r"(?i)co-authored-by|signed-off-by|generated (with|by) |\U0001F916")

allow = []
accepted = {}  # commit sha prefix -> reason, from 'commit:<sha>|reason' lines
if os.path.isfile(al):
    for l in open(al, encoding="utf-8", errors="replace").read().splitlines():
        t = l.rstrip("\r")
        if not t.strip() or t.lstrip().startswith("#") or "|" not in t: continue
        p, lit = t.split("|", 1)
        if p.strip().startswith("commit:") and lit: accepted[p.strip()[7:]] = lit
        elif p.strip() and lit: allow.append((p.strip(), lit))

hits = 0
def is_accepted(sha): return any(sha.startswith(a) for a in accepted)
def mask(s): return s[:6] + "..." if len(s) > 6 else s[:2] + "***"
def report(where, kind, text):
    global hits
    hits += 1
    print("%s %s [%s]" % (where, kind, mask(text)))

def scan(where, text, file=None, emails=True, attribution=False):
    """Scan one line of text; every distinct rule reports at most once per line."""
    if file and any((p == "*" or p == file) and lit in text for p, lit in allow): return
    low = text.lower()
    for e in exact:
        i = low.find(e.lower())
        if i >= 0: report(where, "deny-list", text[i:i + len(e)])
    for r in rx:
        m = r.search(text)
        if m: report(where, "deny-list pattern", m.group(0))
    for r in TOKEN_SHAPES:
        m = r.search(text)
        if m: report(where, "secret or personal path", m.group(0))
    if emails:
        for m in EMAIL.finditer(text):
            if not EMAIL_OK.search(m.group(1)): report(where, "e-mail address", m.group(0))
    if attribution:
        if TRAILER.match(text) or ATTRIBUTION.search(text): report(where, "trailer or attribution", text.strip())

def scan_block(where, text, **kw):
    for n, l in enumerate((text or "").splitlines(), 1):
        scan("%s:%d" % (where, n), l, **kw)

# ---- refs ---------------------------------------------------------------
refs = []
for line in git("for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes", "refs/tags").splitlines():
    if line.endswith("/HEAD"): continue
    refs.append(line)
print("audit: %d refs (%s)" % (len(refs), "deny-list in use" if dl else "public-safe checks only, no deny-list"))

for r in refs:
    short = re.sub(r"^refs/(heads|remotes|tags)/", "", r)
    scan("ref " + r.split("/")[1] + ":" + short, short, attribution=False)

# ---- file content: every blob reachable from any ref, history included ------
tips = {}
for r in refs:
    out = git("ls-tree", "-r", "-z", r, raw=True).decode("utf-8", "replace")
    for ent in out.split("\0"):
        if not ent: continue
        meta, path = ent.split("\t", 1)
        tips.setdefault(meta.split()[2], set()).add(re.sub(r"^refs/(heads|remotes|tags)/", "", r))
objs = {}
for line in git("rev-list", "--objects", *refs).splitlines():
    sha, _, path = line.partition(" ")
    if path: objs.setdefault(sha, path)
names = set()
for path in sorted(set(objs.values())):
    scan("name " + path, path, emails=False)
if objs:
    proc = subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    for sha, path in sorted(objs.items(), key=lambda kv: kv[1]):
        proc.stdin.write((sha + "\n").encode()); proc.stdin.flush()
        header = proc.stdout.readline().decode().split()
        size = int(header[2])
        data = proc.stdout.read(size); proc.stdout.read(1)
        if header[1] != "blob" or b"\0" in data[:8000]: continue
        where = "%s@%s" % (path, ",".join(sorted(tips[sha])) if sha in tips else "history")
        for n, l in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            scan("%s:%d" % (where, n), l, file=path)
    proc.stdin.close(); proc.wait()
print("audit: %d blobs reachable from refs" % len(objs))

# ---- commits: identities and messages -------------------------------------
fmt = "%H%x1f%an <%ae>%x1f%cn <%ce>%x1f%B%x1e"
log = git("log", "--format=" + fmt, *refs)
ncommits = 0
for rec in log.split("\x1e"):
    rec = rec.strip("\n")
    if not rec: continue
    ncommits += 1
    sha, author, committer, msg = rec.split("\x1f", 3)
    for role, ident in (("author", author), ("committer", committer)):
        if ident != NEUTRAL and not is_accepted(sha): report("commit %s %s" % (sha[:10], role), "non-neutral identity", ident)
    scan_block("commit %s message" % sha[:10], msg, attribution=True)
print("audit: %d commits on %d refs" % (ncommits, len(refs)))
for a, why in accepted.items(): print("audit: accepted identity exception for commit %s: %s" % (a, why))

# ---- pull requests and issues (titles, bodies, comments) -----------------
def gh(*args):
    p = subprocess.run(["gh", *args], capture_output=True)
    if p.returncode != 0: raise RuntimeError(p.stderr.decode("utf-8", "replace").strip().splitlines()[-1] if p.stderr.strip() else "gh failed")
    return json.loads(p.stdout.decode("utf-8", "replace"))

if remote:
    try:
        repo = os.environ.get("GITHUB_REPOSITORY")
        if not repo:
            repo = gh("repo", "view", "--json", "nameWithOwner")["nameWithOwner"]
        prs = gh("pr", "list", "-R", repo, "--state", "all", "--limit", "1000", "--json", "number,title,body,headRefName,comments")
        issues = gh("issue", "list", "-R", repo, "--state", "all", "--limit", "1000", "--json", "number,title,body,comments")
        for pr in prs:
            w = "pr #%d" % pr["number"]
            scan(w + " title", pr["title"], attribution=True)
            scan(w + " branch", pr["headRefName"])
            scan_block(w + " body", pr["body"], attribution=True)
            for i, c in enumerate(pr["comments"], 1): scan_block("%s comment %d" % (w, i), c["body"], attribution=True)
            # Commits GitHub holds for the PR, including ones on branches already deleted.
            for c in gh("api", "--paginate", "--slurp", "repos/%s/pulls/%d/commits" % (repo, pr["number"])):
                for c in c:
                    cm = c["commit"]
                    for role in ("author", "committer"):
                        ident = "%s <%s>" % (cm[role]["name"], cm[role]["email"])
                        if ident != NEUTRAL and not is_accepted(c["sha"]): report("%s commit %s %s" % (w, c["sha"][:10], role), "non-neutral identity", ident)
                    scan_block("%s commit %s message" % (w, c["sha"][:10]), cm["message"], attribution=True)
        for it in issues:
            w = "issue #%d" % it["number"]
            scan(w + " title", it["title"], attribution=True)
            scan_block(w + " body", it["body"], attribution=True)
            for i, c in enumerate(it["comments"], 1): scan_block("%s comment %d" % (w, i), c["body"], attribution=True)
        print("audit: %d pull requests, %d issues" % (len(prs), len(issues)))
    except (RuntimeError, FileNotFoundError, KeyError) as e:
        if require_gh:
            print("audit: GitHub API unavailable: %s" % e, file=sys.stderr); sys.exit(2)
        print("audit: pull requests and issues SKIPPED (%s)" % e)
else:
    print("audit: pull requests and issues skipped (--no-remote)")

if hits:
    print("privacy-audit: %d finding(s)." % hits); sys.exit(1)
print("privacy-audit: clean")
PYEOF
