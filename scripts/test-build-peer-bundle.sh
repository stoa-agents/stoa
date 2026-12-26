#!/usr/bin/env bash
# A failed regeneration must leave the working peer and its lockfile intact.
# Use a malformed offline package so the failure precedes any npm install.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{scripts,peer/patches,src/mcp}
cp "$repo"/scripts/{build-peer-bundle.sh,peer-endpoints-transform.mjs,peer-install.sh} "$work/scripts/"
for name in openbot-peer.mjs UPSTREAM package.json package-lock.json; do
  echo "original $name" > "$work/peer/$name"
done
cp -r "$work/peer" "$work/before"
touch "$work/src/mcp/build.mjs"
cat > "$work/src/mcp/package.mjs" <<'JS'
import { mkdirSync, writeFileSync } from 'node:fs';
const dest = process.argv[2];
mkdirSync(dest + '/.build', { recursive: true });
mkdirSync(dest + '/node_modules');
writeFileSync(dest + '/.build/openbot-peer.mjs', 'unexpected layout\n');
writeFileSync(dest + '/UPSTREAM', 'unverified\n');
JS
if bash "$work/scripts/build-peer-bundle.sh" "$work/src" > "$work/log" 2>&1; then
  echo "accepted an unexpected peer layout" >&2
  exit 1
fi
grep -q 'found 0' "$work/log" || { cat "$work/log" >&2; exit 1; }
diff -r "$work/before" "$work/peer"
echo "ok - a failed peer transform leaves the previous runtime intact"
