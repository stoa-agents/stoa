#!/usr/bin/env bash
# External-host allowlist check. Needs no secret, so it runs on fork pull requests.
#
#   scripts/check-external-hosts.sh [--self-test] [--list]
#
# Scans every tracked text file (a plain directory walk when there is no git checkout) for
# hosts: http/https/ws/wss/ftp/ssh/git URLs, host:port, git@host, container registry
# references and bare domain names. Every host must match an entry of
# scripts/external-hosts-allowlist.txt (env STOA_HOSTS_ALLOWLIST overrides): an exact host
# or an explicit '*.suffix' pattern. Sections in the file are informational; entries that
# only the vendored peer bundle (peer/) needs live in their own section.
# --list prints every host found with the number of files; --self-test also proves the
# check fails on a non-allowlisted host. Exit 0 clean, 1 on any unlisted host, 2 on error.
set -u
SELF=0; LIST=0
for a in "$@"; do
  case "$a" in
    --self-test) SELF=1 ;;
    --list) LIST=1 ;;
    *) echo "usage: check-external-hosts.sh [--self-test] [--list]" >&2; exit 2 ;;
  esac
done
PY=""
for c in python3 python; do
  if "$c" -c 'import sys; sys.exit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then PY="$c"; break; fi
done
[ -n "$PY" ] || { echo "python 3 required" >&2; exit 2; }
root="$(cd "$(dirname "$0")/.." && pwd)"
export STOA_HOSTS_ALLOWLIST="${STOA_HOSTS_ALLOWLIST:-$root/scripts/external-hosts-allowlist.txt}"
export HOSTS_ROOT="$root" HOSTS_LIST="$LIST"

exec "$PY" - "$SELF" <<'PYEOF'
import ipaddress, os, re, subprocess, sys, tempfile

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

root = os.environ["HOSTS_ROOT"]
al_path = os.environ["STOA_HOSTS_ALLOWLIST"]
list_mode = os.environ.get("HOSTS_LIST") == "1"
self_test = sys.argv[1] == "1"

def load_allowlist(path):
    exact, suffix = set(), []
    for l in open(path, encoding="utf-8").read().splitlines():
        t = l.split("#", 1)[0].strip().lower()
        if not t:
            continue
        if t.startswith("*."):
            s = t[2:]
            if "." not in s:
                print("allowlist: %r is a TLD wildcard, not allowed" % t, file=sys.stderr); sys.exit(2)
            suffix.append("." + s)
        elif "*" in t:
            print("allowlist: %r: only a leading '*.suffix' is allowed" % t, file=sys.stderr); sys.exit(2)
        else:
            exact.add(t)
    return exact, suffix

def allowed(host, exact, suffix):
    return host in exact or any(host.endswith(s) for s in suffix)

# Top-level domains that make a bare dotted token count as a host name. Country codes and
# TLDs that are also file extensions or code (.sh, .rs, .md, .py, .to, .at, .is, .run) are
# left out here; a host on one of them is still found when it appears in a URL, git@ or
# host:port form.
TLDS = "com org net io dev ai co cloud xyz tech biz edu gov eu example invalid localhost".split()
TLD_RE = "|".join(sorted(TLDS, key=len, reverse=True))
LABEL = r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?"
SCHEME_URL = re.compile(r"(?i)\b(?:https?|wss?|ftp|sftp|ssh|git|git\+https|git\+ssh|redis|postgres(?:ql)?|mysql|amqps?|mongodb(?:\+srv)?|nats|tcp|turns?|stuns?)://([^\s/\"'<>`\\)\]}|,;]*)")
GIT_AT = re.compile(r"(?i)\b[a-z0-9._-]+@(" + LABEL + r"(?:\." + LABEL + r")+):")
HOST_PORT = re.compile(r"(?i)(?<![\w./@-])(" + LABEL + r"(?:\." + LABEL + r")*):(\d{2,5})\b(?!\.\d)")
BARE = re.compile(r"(?i)(?<![\w@./-])((?:" + LABEL + r"\.)+(?:" + TLD_RE + r"))(?![\w-])(?!\.[a-z0-9])")
TURN = re.compile(r"(?i)\b(?:turns?|stuns?):(" + LABEL + r"(?:\." + LABEL + r")*)")
PLACEHOLDER = re.compile(r"[<>{}$%*]|^\.|\.$")

def host_of(authority):
    a = authority
    a = re.split(r"[?#]", a, maxsplit=1)[0]
    if "@" in a:
        a = a.rsplit("@", 1)[1]
    if a.startswith("["):
        return a[1:a.index("]")].lower() if "]" in a else None
    return a.split(":", 1)[0].lower().strip(".")

def is_ip(h):
    try:
        ipaddress.ip_address(h); return True
    except ValueError:
        return False

# Hosts that are not external at all: loopback, unspecified, private literals used in
# tests of the guards themselves are listed in the allowlist, not special-cased here.
def hosts_in(text):
    found = set()
    for m in SCHEME_URL.finditer(text):
        h = host_of(m.group(1))
        if h: found.add(h)
    for m in GIT_AT.finditer(text):
        found.add(m.group(1).lower())
    for m in TURN.finditer(text):
        found.add(m.group(1).lower())
    for m in HOST_PORT.finditer(text):
        h = m.group(1).lower()
        if "." in h or h == "localhost":
            found.add(h)
    for m in BARE.finditer(text):
        found.add(m.group(1).lower())
    # A host without a dot (other than localhost) is a local service name, not an external host.
    return {h for h in found if h and not PLACEHOLDER.search(h) and ("." in h or h == "localhost" or ":" in h)}

def tracked_files():
    try:
        p = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True)
        if p.returncode == 0 and p.stdout:
            return [f for f in p.stdout.decode("utf-8", "replace").split("\0") if f]
    except FileNotFoundError:
        pass
    out = []
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "target", "node_modules")]
        for f in files:
            out.append(os.path.relpath(os.path.join(d, f), root).replace(os.sep, "/"))
    return sorted(out)

def scan(files):
    """host -> set of files, for every file that is text."""
    found = {}
    for rel in files:
        path = rel if os.path.isabs(rel) else os.path.join(root, rel)
        try:
            data = open(path, "rb").read()
        except OSError:
            continue
        if b"\0" in data[:8000]:
            continue
        for h in hosts_in(data.decode("utf-8", "replace")):
            found.setdefault(h, set()).add(rel)
    return found

exact, suffix = load_allowlist(al_path)

if self_test:
    with tempfile.TemporaryDirectory() as d:
        bad = os.path.join(d, "bad.txt")
        good = os.path.join(d, "good.txt")
        # Built from pieces so this file does not contain the hosts it plants.
        open(bad, "w").write("see https://unlisted-host." + "stoa-selftest" + ".net/x and db." + "stoa-selftest" + ".dev:5432\n")
        open(good, "w").write("see https://github.com/x, http://localhost:8080 and https://user@example.com/\n")
        gh = scan([good])
        gb = scan([bad])
        ok_good = all(allowed(h, exact, suffix) for h in gh)
        bad_hosts = [h for h in gb if not allowed(h, exact, suffix)]
        if not ok_good or len(bad_hosts) != 2:
            print("self-test FAILED: good=%s bad=%s" % (sorted(gh), sorted(gb)), file=sys.stderr); sys.exit(1)
    print("self-test: an unlisted host is reported, listed hosts pass")

found = scan(tracked_files())
if list_mode:
    for h in sorted(found):
        print("%-45s %s %d file(s)" % (h, "ok " if allowed(h, exact, suffix) else "NEW", len(found[h])))
bad = {h: f for h, f in found.items() if not allowed(h, exact, suffix)}
for h in sorted(bad):
    print("external host not in scripts/external-hosts-allowlist.txt: %s (%s)" % (h, ", ".join(sorted(bad[h])[:3])))
if bad:
    print("check-external-hosts: %d unlisted host(s). Add a host only if it is a public domain this project legitimately references." % len(bad))
    sys.exit(1)
print("check-external-hosts: clean (%d hosts, all allowlisted)" % len(found))
PYEOF
