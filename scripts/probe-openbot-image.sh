#!/usr/bin/env bash
# Probe an openbot-enabled image with disposable keys, mock hosts and
# fixture sessions. Check a main conversation across page boundaries,
# then assert the openbot catalog is present (including general.guidance),
# operations visibility is policy gated (inspect op visible, write op
# hidden; the send tools are listed because a host is pinned), and
# events/list exposes openbot.channel_changed for the pinned host.
# Usage: scripts/probe-openbot-image.sh <image-tag> [--conversation-only]
set -euo pipefail
tag="${1:?usage: probe-openbot-image.sh <image-tag>}"
# Also run the conversation regression during full verification. It uses
# only loopback inside the existing image and needs no host ports.
docker run --rm -i --network none --read-only --tmpfs /tmp:size=32m \
  --cap-drop ALL --security-opt no-new-privileges \
  --entrypoint /usr/local/bin/node "$tag" --input-type=module \
  <"$(dirname "$0")/probe-openbot-conversation.mjs"
if [ "${2:-}" = --conversation-only ]; then exit 0; fi

work="$(mktemp -d)"
name="stoa-openbot-probe-$$"
name2="stoa-openbot-probe2-$$"
name3="stoa-openbot-probe3-$$"
cleanup() {
  docker rm -fv "$name" "$name2" "$name3" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

key="probe-key-0123456789abcdef"
hash="$(printf '%s' "$key" | sha256sum | cut -d' ' -f1)"
mkdir -p "$work/secrets"
printf '[{"name":"probe","key_sha256":"%s","scopes":["openbot","opencode.use","knock.send","general.edit"]}]\n' \
  "$hash" >"$work/secrets/static-keys.json"
# One pinned host, inspect-only operations grant. Policy files must be
# owner-only (the loader refuses anything else), like the server's own loader.
printf '{"hosts":{"probehost":{"fingerprint":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","required":true,"operations":{"inspect":true}}}}' \
  >"$work/secrets/policy.json"
chmod 600 "$work/secrets/policy.json"

# Fixture session + mock peer: the probe must exercise one
# host-dependent call through the module's own watch dispatch, not
# just the catalog (a past failure was a peer leg
# that never became ready while every catalog check passed). The
# mock peer answers the watch handshake with a realistic
# snapshot — one room built exactly the way the real peer's
# observer builds it (channels.mjs): the signature is the peer's
# own digest recipe (sha256 hex of the JSON array [revision,
# archived, activeTasks, openTasks, lastMessage]) and a channel
# with no last message carries status/lastAt as null — and framed
# `agents` calls with one fixture agent.
printf 'probe-session' >"$work/secrets/session"
chmod 600 "$work/secrets/session"
cat >"$work/mock-peer.mjs" <<'MOCK'
import { createInterface } from 'node:readline';
import { createHash } from 'node:crypto';
const digest = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const room = {
  id: 'room1', name: 'Probe Room', revision: 4, archived: false, activeTasks: 0,
  status: null, lastAt: null,
  signature: digest([4, false, 0, 0, null]),
};
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })[Symbol.asyncIterator]();
const first = (await lines.next()).value;
const query = JSON.parse(first);
if (query.op === 'watch') {
  process.stdout.write(JSON.stringify({ trigger: 'sync', rooms: [room] }) + '\n');
  for await (const line of lines) {
    const { callId, command } = JSON.parse(line);
    const result = command.op === 'agents'
      ? { agents: [{ id: 'a1', name: 'Probe Agent' }] }
      : {};
    process.stdout.write(JSON.stringify({ replyTo: callId, result }) + '\n');
  }
} else {
  process.stdout.write(JSON.stringify({ result: {} }));
}
MOCK

# Run as the invoking user: the policy loader refuses files not owned
# by the server process (the private-file discipline), and the
# probe secrets are owned by whoever created them.
docker run -d --name "$name" --read-only \
  --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:18766:18765 \
  -v "$work/secrets:/secrets:ro" \
  -v "$work/mock-peer.mjs:/mock-peer.mjs:ro" \
  -e STOA_BASE_URL=http://127.0.0.1:18766 \
  -e STOA_ALLOWED_HOSTS=127.0.0.1 \
  -e STOA_DATA_DIR=/tmp/data \
  -e STOA_SECRETS_DIR=/secrets \
  -e STOA_OPENBOT_POLICY_PATH=/secrets/policy.json \
  -e STOA_OPENBOT_SESSION_CREDENTIAL_REF=session \
  -e STOA_OPENBOT_STATE_DIR=/tmp/data/openbot \
  -e STOA_OPENBOT_PEER_BINARY=/mock-peer.mjs \
  -e STOA_OPENBOT_API_URL=https://api.example.test \
  -e STOA_OPENBOT_SIGNAL_URL=wss://signal.example.test/v1/signal \
  "$tag" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$name" /usr/local/bin/stoa healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name" /usr/local/bin/stoa healthcheck

rpc() {
  curl -fsS -X POST http://127.0.0.1:18766/mcp \
    -H 'content-type: application/json' \
    -H 'accept: application/json, text/event-stream' \
    -H "authorization: Bearer $key" \
    -d "$1"
}

rpc '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"probe","version":"0"}}}' \
  >"$work/initialize.json"
rpc '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
  >"$work/tools.json"
rpc '{"jsonrpc":"2.0","id":4,"method":"events/list","params":{"cursor":null}}' \
  >"$work/events.json"

python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
tools = json.load(open(f"{work}/tools.json"))
names = [t["name"] for t in tools["result"]["tools"]]
# Core openbot catalog present.
for expected in ("openbot.list_hosts", "openbot.list_agents", "openbot.list_channels",
                 "openbot.read_channel_events"):
    assert expected in names, (expected, names)
# general.guidance requires no module scope, so it is
# listed for every authenticated client. The write tool,
# general.guidance_update, needs the general.edit scope, which
# the probe key holds.
assert "general.guidance" in names, names
assert "general.guidance_update" in names, names
# Policy-gated visibility: the probe host grants inspect only, so an
# inspect operation is listed and a write operation is not. The send
# tools are different: now that the per-agent send_to
# gate is removed, they register whenever any host is pinned — their per-call
# gate is now auth + openbot scope + pinned host, same as reads — so
# with one pinned host they are listed even on an inspect-only
# policy. (Broadcast stays an operations tool and remains gated.)
assert "openbot.get_usage" in names, names
assert "openbot.start_thread" not in names, names
assert "openbot.broadcast_channel_message" not in names, names
assert "openbot.send_message" in names, names
assert "openbot.send_channel_message" in names, names
events = json.load(open(f"{work}/events.json"))
ev = {e["name"]: e for e in events["result"]["events"]}
assert "openbot.channel_changed" in ev, events
hosts_enum = ev["openbot.channel_changed"]["inputSchema"]["properties"]["hostId"]["enum"]
assert hosts_enum == ["probehost"], events
print("openbot probe OK: catalog, policy-gated visibility, channel_changed event")
PY

# Host-dependent call through the watch dispatch: the mock peer's
# snapshot makes the watch ready, then list_agents must round-trip a
# framed call and return the fixture agent. A peer leg that never
# becomes ready fails here (after the server's call budget) instead
# of shipping.
curl -fsS --max-time 90 -X POST http://127.0.0.1:18766/mcp \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H "authorization: Bearer $key" \
  -d '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"openbot.list_agents","arguments":{"host_id":"probehost"}}}' \
  >"$work/agents.json"
python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
resp = json.load(open(f"{work}/agents.json"))
text = json.dumps(resp)
assert "Probe Agent" in text, resp
assert "not ready" not in text and "timed out" not in text, resp
print("openbot probe OK: host-dependent list_agents round-trip via watch dispatch")
PY

# The healthy watch must never produce a snapshot-validation
# error: the realistic packet above is what real hosts
# send, and the phase-2 failure below is the other shape
# real peers produced.
if docker logs "$name" 2>&1 | grep -q "Invalid snapshot"; then
  echo "openbot probe FAILED: phase-1 logs contain 'Invalid snapshot'" >&2
  docker logs "$name" 2>&1 | grep "Invalid snapshot" >&2
  exit 1
fi

# Phase 2: the peer's terminal line. When the real peer's invoke
# fails, main() writes {"error":"remote_failed"} with NO trailing
# newline and exits (verified against the vendored bundle). The
# watch must log that as a peer exit — it was once
# logged as "snapshot rejected: ... Invalid snapshot" because
# the terminal line was fed to the snapshot validator, which
# masked the peer's death (and, with it, the deployment fault
# killing the peers) as a validation failure.
cat >"$work/mock-peer-terminal.mjs" <<'MOCK'
import { createInterface } from 'node:readline';
import { createHash } from 'node:crypto';
const digest = (value) => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const room = {
  id: 'room1', name: 'Probe Room', revision: 4, archived: false, activeTasks: 0,
  status: null, lastAt: null,
  signature: digest([4, false, 0, 0, null]),
};
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })[Symbol.asyncIterator]();
const first = (await lines.next()).value;
const query = JSON.parse(first);
if (query.op === 'watch') {
  process.stdout.write(JSON.stringify({ trigger: 'sync', rooms: [room] }) + '\n');
  // main()'s terminal line: no trailing newline, flush, exit.
  process.stdout.write('{"error":"remote_failed"}', () => process.exit(0));
} else {
  process.stdout.write(JSON.stringify({ result: {} }));
}
MOCK

docker run -d --name "$name2" --read-only \
  --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:18767:18765 \
  -v "$work/secrets:/secrets:ro" \
  -v "$work/mock-peer-terminal.mjs:/mock-peer.mjs:ro" \
  -e STOA_BASE_URL=http://127.0.0.1:18767 \
  -e STOA_ALLOWED_HOSTS=127.0.0.1 \
  -e STOA_DATA_DIR=/tmp/data \
  -e STOA_SECRETS_DIR=/secrets \
  -e STOA_OPENBOT_POLICY_PATH=/secrets/policy.json \
  -e STOA_OPENBOT_SESSION_CREDENTIAL_REF=session \
  -e STOA_OPENBOT_STATE_DIR=/tmp/data/openbot \
  -e STOA_OPENBOT_PEER_BINARY=/mock-peer.mjs \
  -e STOA_OPENBOT_API_URL=https://api.example.test \
  -e STOA_OPENBOT_SIGNAL_URL=wss://signal.example.test/v1/signal \
  "$tag" >/dev/null

found=""
for _ in $(seq 1 30); do
  if docker logs "$name2" 2>&1 | grep -q "peer exited with error: remote_failed"; then
    found=1
    break
  fi
  sleep 1
done
if [ -z "$found" ]; then
  echo "openbot probe FAILED: terminal peer line not logged as a peer exit" >&2
  docker logs "$name2" 2>&1 | tail -20 >&2
  exit 1
fi
if docker logs "$name2" 2>&1 | grep -q "Invalid snapshot"; then
  echo "openbot probe FAILED: terminal peer line misreported as 'Invalid snapshot'" >&2
  docker logs "$name2" 2>&1 | grep "Invalid snapshot" >&2
  exit 1
fi
echo "openbot probe OK: terminal peer line logged as peer exit, never as a snapshot rejection"

# Phase 3: the one-shot fallback (round 3). Watches can
# flap — the peer connects, drops (remote_failed), and reconnects
# fail (connect_failed) for tens of seconds — while a standalone
# peer connects in ~1s. This mock peer accepts the watch request
# and then never emits a snapshot, so the watch never becomes
# ready; the same binary answers one-shot invocations (any non-
# watch first line) with a fixture agent. list_agents must return
# that agent via the fallback, promptly — before this fix the
# call burned the whole 45s budget in the readiness wait and
# failed "not ready".
cat >"$work/mock-peer-silent-watch.mjs" <<'MOCK'
import { createInterface } from 'node:readline';
const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })[Symbol.asyncIterator]();
const first = (await lines.next()).value;
const query = JSON.parse(first);
if (query.op === 'watch') {
  // Hold the process open, emit nothing: readiness never comes.
  setInterval(() => {}, 1000);
} else {
  const result = query.op === 'agents'
    ? { agents: [{ id: 'a2', name: 'Fallback Agent' }] }
    : {};
  process.stdout.write(JSON.stringify({ result }) + '\n');
}
MOCK

docker run -d --name "$name3" --read-only \
  --user "$(id -u):$(id -g)" \
  --tmpfs /tmp:size=16m --cap-drop ALL --security-opt no-new-privileges \
  -p 127.0.0.1:18768:18765 \
  -v "$work/secrets:/secrets:ro" \
  -v "$work/mock-peer-silent-watch.mjs:/mock-peer.mjs:ro" \
  -e STOA_BASE_URL=http://127.0.0.1:18768 \
  -e STOA_ALLOWED_HOSTS=127.0.0.1 \
  -e STOA_DATA_DIR=/tmp/data \
  -e STOA_SECRETS_DIR=/secrets \
  -e STOA_OPENBOT_POLICY_PATH=/secrets/policy.json \
  -e STOA_OPENBOT_SESSION_CREDENTIAL_REF=session \
  -e STOA_OPENBOT_STATE_DIR=/tmp/data/openbot \
  -e STOA_OPENBOT_PEER_BINARY=/mock-peer.mjs \
  -e STOA_OPENBOT_API_URL=https://api.example.test \
  -e STOA_OPENBOT_SIGNAL_URL=wss://signal.example.test/v1/signal \
  "$tag" >/dev/null

for _ in $(seq 1 30); do
  if docker exec "$name3" /usr/local/bin/stoa healthcheck; then
    break
  fi
  sleep 1
done
docker exec "$name3" /usr/local/bin/stoa healthcheck

started="$(date +%s)"
curl -fsS --max-time 90 -X POST http://127.0.0.1:18768/mcp \
  -H 'content-type: application/json' \
  -H 'accept: application/json, text/event-stream' \
  -H "authorization: Bearer $key" \
  -d '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"openbot.list_agents","arguments":{"host_id":"probehost"}}}' \
  >"$work/fallback.json"
elapsed="$(( $(date +%s) - started ))"
python3 - "$work" <<'PY'
import json, sys
work = sys.argv[1]
resp = json.load(open(f"{work}/fallback.json"))
text = json.dumps(resp)
assert "Fallback Agent" in text, resp
assert "not ready" not in text and "timed out" not in text, resp
print("openbot probe OK: list_agents answered by the one-shot fallback")
PY
# The pre-fix behaviour burned the full 45s call budget before
# failing; grace (3s) + a one-shot spawn must land far inside it.
if [ "$elapsed" -ge 40 ]; then
  echo "openbot probe FAILED: fallback call took ${elapsed}s (watch-down calls must not burn the call budget)" >&2
  exit 1
fi
if ! docker logs "$name3" 2>&1 | grep -q "falling back to one-shot peer"; then
  echo "openbot probe FAILED: fallback not logged as taken" >&2
  docker logs "$name3" 2>&1 | tail -20 >&2
  exit 1
fi
echo "openbot probe OK: fallback engaged in ${elapsed}s and logged"
