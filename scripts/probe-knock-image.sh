#!/usr/bin/env bash
# Probe a knock-enabled image: run it isolated with a disposable static key,
# assert initialize advertises capabilities.events, tools/list contains
# knock.send, and events/list exposes knock.message before label registration.
# Usage: scripts/probe-knock-image.sh <image-tag>
set -euo pipefail
tag="${1:?usage: probe-knock-image.sh <image-tag>}"
work="$(mktemp -d)"
name="stoa-knock-probe-$$"
cleanup() {
  docker rm -fv "$name" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

key="probe-key-0123456789abcdef"
hash="$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)"
mkdir -p "$work/secrets"
printf '[{"name":"probe","key_sha256":"%s","scopes":["knock.send","opencode.use"]}]\n' \
  "$hash" >"$work/secrets/static-keys.json"

docker run -d --name "$name" --read-only \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:18765:18765 \
  -v "$work/secrets:/secrets:ro" \
  -e STOA_BASE_URL=http://127.0.0.1:18765 \
  -e STOA_ALLOWED_HOSTS=127.0.0.1 \
  -e STOA_DATA_DIR=/tmp/data \
  -e STOA_SECRETS_DIR=/secrets \
  "$tag" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$name" /usr/local/bin/stoa healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name" /usr/local/bin/stoa healthcheck
docker exec "$name" /usr/local/bin/stoa check

rpc() {
  curl -fsS -X POST http://127.0.0.1:18765/mcp \
    -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' \
    -H "authorization: Bearer $key" \
    -d "$1"
}

rpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  >"$work/initialize.json"
rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  >"$work/tools.json"
rpc '{"jsonrpc":"2.0","id":3,"method":"events/list","params":{"cursor":null}}' \
  >"$work/events.json"
rpc '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"knock.register_subscriber","arguments":{"label":"probe","backend":"mcp-events"}}}' \
  >"$work/register.json"

python3 - "$work" <<'PY'
import json, re, sys
work = sys.argv[1]
init = json.load(open(f"{work}/initialize.json"))
assert init["result"]["capabilities"].get("events") == {}, init
tools = json.load(open(f"{work}/tools.json"))
names = [t["name"] for t in tools["result"]["tools"]]
assert "knock.send" in names, names
assert "knock.list_subscribers" in names, names
assert "knock.inbox" in names, names
reg = json.load(open(f"{work}/register.json"))
assert reg["result"]["structuredContent"]["label"] == "probe", reg
events = json.load(open(f"{work}/events.json"))
ev = events["result"]["events"]
knock = [e for e in ev if e["name"] == "knock.message"]
assert len(knock) == 1, events
label = knock[0]["inputSchema"]["properties"]["label"]
assert label["type"] == "string" and "enum" not in label, events
assert re.fullmatch(label["pattern"], reg["result"]["structuredContent"]["label"]), events
print("knock probe OK: capabilities.events, knock tools, knock.message event")
PY
