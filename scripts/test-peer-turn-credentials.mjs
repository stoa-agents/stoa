#!/usr/bin/env node
// Regression test for the TURN credential mangling fixed by the local
// patch to the vendored node-datachannel polyfill.
//
// Root cause: the OpenBot signal mints TURN usernames as
// "<expiry>:<sessionId>". The stock polyfill embedded credentials into
// the server URL as userinfo; the native client splits userinfo at the
// first colon, so coturn received the bare expiry as the username and
// rejected every TURN allocation — peers got no relay candidate. The
// patch converts credentialed TURN URLs to native IceServer objects
// ({hostname, port, username, password, relayType}), which carry the
// credential byte-for-byte.
//
// Part A (seam): drive the patched CJS polyfill with a recording fake
// native PeerConnection and assert the exact config the native layer
// receives. Part B: the ESM copy (what the peer bundle actually loads)
// carries the identical transform and still loads. Part C: when UDP
// loopback works, capture a real TURN Allocate against a stub server
// through the real native layer and assert the USERNAME attribute is
// the full colon username; skipped (or failed, when
// REQUIRE_TURN_CAPTURE=1) where UDP is unavailable, e.g. sandboxed
// shells — the in-image probe sets REQUIRE_TURN_CAPTURE=1.
//
// Usage: node scripts/test-peer-turn-credentials.mjs
// Env:   OPENBOT_PEER_DIR (default: ../peer relative to this script)
import assert from 'node:assert/strict';
import dgram from 'node:dgram';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const peerDir = process.env.OPENBOT_PEER_DIR
  ?? path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'peer');
const require = createRequire(path.join(peerDir, 'package.json'));

const USERNAME = '1797644595:17bbdd0e-2da9-43a5-b2f1-64d4150512fe';
const CREDENTIAL = 'kX9+28charHmacCredentialValue=';

let failures = 0;
function check(name, fn) {
  try {
    fn();
    console.log(`ok - ${name}`);
  } catch (err) {
    failures++;
    console.error(`FAIL - ${name}: ${err.message}`);
  }
}

// ---------- Part A: seam test through the patched CJS polyfill ----------
const lib = require(path.join(peerDir, 'node_modules/node-datachannel/dist/cjs/lib/index.cjs'));
const RealPeerConnection = lib.PeerConnection;
const recorded = [];
class RecordingPeerConnection {
  constructor(name, config) {
    recorded.push({ name, config });
  }
  onStateChange() {}
  onIceStateChange() {}
  onSignalingStateChange() {}
  onGatheringStateChange() {}
  onDataChannel() {}
  onLocalDescription() {}
  onLocalCandidate() {}
  close() {}
}
lib.PeerConnection = RecordingPeerConnection;
const { RTCPeerConnection } = require(
  path.join(peerDir, 'node_modules/node-datachannel/dist/cjs/polyfill/index.cjs'),
);

function nativeIceServers(config) {
  recorded.length = 0;
  const pc = new RTCPeerConnection(config);
  pc.close();
  assert.equal(recorded.length, 1, 'native PeerConnection constructed once');
  return recorded[0].config.iceServers;
}

check('colon TURN username reaches the native layer byte-for-byte', () => {
  const servers = nativeIceServers({
    iceServers: [{ urls: 'turn:turn.example.test:3478', username: USERNAME, credential: CREDENTIAL }],
  });
  assert.deepEqual(servers, [{
    hostname: 'turn.example.test',
    port: 3478,
    username: USERNAME,
    password: CREDENTIAL,
    relayType: 'TurnUdp',
  }]);
  assert.equal(servers[0].username.length, USERNAME.length);
  assert.equal(servers[0].password.length, CREDENTIAL.length);
});

check('default ports and turns -> TurnTls', () => {
  assert.deepEqual(
    nativeIceServers({ iceServers: [{ urls: 'turn:turn.example.com', username: USERNAME, credential: CREDENTIAL }] }),
    [{ hostname: 'turn.example.com', port: 3478, username: USERNAME, password: CREDENTIAL, relayType: 'TurnUdp' }],
  );
  assert.deepEqual(
    nativeIceServers({ iceServers: [{ urls: 'turns:turn.example.com', username: USERNAME, credential: CREDENTIAL }] }),
    [{ hostname: 'turn.example.com', port: 5349, username: USERNAME, password: CREDENTIAL, relayType: 'TurnTls' }],
  );
  assert.deepEqual(
    nativeIceServers({ iceServers: [{ urls: 'turns:turn.example.com:8443', username: USERNAME, credential: CREDENTIAL }] }),
    [{ hostname: 'turn.example.com', port: 8443, username: USERNAME, password: CREDENTIAL, relayType: 'TurnTls' }],
  );
});

check('turn ?transport=tcp -> TurnTcp', () => {
  assert.deepEqual(
    nativeIceServers({ iceServers: [{ urls: 'turn:turn.example.com:3478?transport=tcp', username: USERNAME, credential: CREDENTIAL }] }),
    [{ hostname: 'turn.example.com', port: 3478, username: USERNAME, password: CREDENTIAL, relayType: 'TurnTcp' }],
  );
});

check('mixed stun+turn entry: stun stays a string, turn becomes an object', () => {
  const servers = nativeIceServers({
    iceServers: [{
      urls: ['stun:stun.example.com:19302', 'turn:turn.example.com:3478'],
      username: USERNAME,
      credential: CREDENTIAL,
    }],
  });
  assert.equal(servers[0], 'stun:stun.example.com:19302');
  assert.deepEqual(servers[1], {
    hostname: 'turn.example.com', port: 3478, username: USERNAME, password: CREDENTIAL, relayType: 'TurnUdp',
  });
});

check('servers without credentials pass through unchanged', () => {
  assert.deepEqual(
    nativeIceServers({ iceServers: [{ urls: ['stun:stun.example.com:19302', 'stun:stun2.example.com'] }] }),
    ['stun:stun.example.com:19302', 'stun:stun2.example.com'],
  );
  assert.deepEqual(nativeIceServers({ iceServers: [] }), []);
});

check('extra colons in username and credential survive (object form)', () => {
  const u = '1797644595:session:with:colons';
  const c = 'cred:with:colons@and-at';
  const servers = nativeIceServers({
    iceServers: [{ urls: 'turn:turn.example.com:3478', username: u, credential: c }],
  });
  assert.equal(servers[0].username, u);
  assert.equal(servers[0].password, c);
});

check('IPv6 TURN host parses with brackets stripped', () => {
  const servers = nativeIceServers({
    iceServers: [{ urls: 'turn:[2001:db8::1]:3478', username: USERNAME, credential: CREDENTIAL }],
  });
  assert.equal(servers[0].hostname, '2001:db8::1');
  assert.equal(servers[0].port, 3478);
});

// ---------- Part B: ESM copy carries the identical transform ----------
const esmFile = path.join(peerDir, 'node_modules/node-datachannel/dist/esm/polyfill/RTCPeerConnection.mjs');
const cjsFile = path.join(peerDir, 'node_modules/node-datachannel/dist/cjs/polyfill/RTCPeerConnection.cjs');
function helperSource(file) {
  const text = readFileSync(file, 'utf8');
  const start = text.indexOf('function turnUrlToNativeIceServer');
  assert.notEqual(start, -1, `${file} is missing the patched helper`);
  const end = text.indexOf('\n}\n', start);
  assert.notEqual(end, -1, `${file} helper is unterminated`);
  return text.slice(start, end + 3);
}
check('ESM and CJS polyfills carry the identical patched helper', () => {
  assert.equal(helperSource(esmFile), helperSource(cjsFile));
  for (const file of [esmFile, cjsFile]) {
    assert.ok(
      readFileSync(file, 'utf8').includes('LOCAL PATCH (Stoa local patch)'),
      `${file} is missing the patch marker`,
    );
  }
});

check('the patch takes TURN host and credentials from the ICE config, none are built in', () => {
  const helper = helperSource(cjsFile);
  assert.ok(!/[a-z0-9-]+\.(com|net|org|run|dev|io)\b/i.test(helper), 'hostname literal in helper');
  assert.ok(!/ob-(api|signal)\./i.test(helper));
  // A distinct host and credential in the config come out the other end.
  const servers = nativeIceServers({
    iceServers: [{ urls: 'turn:relay-from-config.example.test:5000', username: 'u:1', credential: 'c-from-config' }],
  });
  assert.deepEqual(servers, [{
    hostname: 'relay-from-config.example.test', port: 5000, username: 'u:1', password: 'c-from-config', relayType: 'TurnUdp',
  }]);
});

try {
  const mod = await import(path.join(peerDir, 'node_modules/node-datachannel/dist/esm/polyfill/index.mjs'));
  const pc = new mod.RTCPeerConnection({ iceServers: [] });
  pc.close();
  console.log('ok - patched ESM polyfill loads and constructs');
} catch (err) {
  failures++;
  console.error(`FAIL - patched ESM polyfill loads and constructs: ${err.message}`);
}

// ---------- Part C: live TURN capture (when UDP loopback works) ----------
lib.PeerConnection = RealPeerConnection;

function udpLoopbackWorks() {
  return new Promise((resolve) => {
    const srv = dgram.createSocket('udp4');
    const timer = setTimeout(() => { try { srv.close(); } catch {} resolve(false); }, 1500);
    srv.on('message', () => { clearTimeout(timer); srv.close(); resolve(true); });
    srv.on('error', () => { clearTimeout(timer); resolve(false); });
    srv.bind(0, '127.0.0.1', () => {
      srv.send('ping', srv.address().port, '127.0.0.1', () => {});
    });
  });
}

function startStubTurn() {
  const sock = dgram.createSocket('udp4');
  const seen = { usernames: [], allocates: 0 };
  let done;
  const result = new Promise((r) => { done = r; });
  const timer = setTimeout(() => done(seen), 9000);
  sock.on('message', (msg, rinfo) => {
    if (msg.length < 20 || msg.readUInt16BE(0) !== 0x0003) return;
    seen.allocates++;
    let off = 20;
    let username = null;
    const end = 20 + msg.readUInt16BE(2);
    while (off + 4 <= end && off + 4 <= msg.length) {
      const atype = msg.readUInt16BE(off);
      const alen = msg.readUInt16BE(off + 2);
      if (atype === 0x0006) username = msg.subarray(off + 4, off + 4 + alen).toString('utf8');
      off += 4 + Math.ceil(alen / 4) * 4;
    }
    if (username !== null) {
      seen.usernames.push(username);
      clearTimeout(timer);
      done(seen);
      return;
    }
    const attrs = [];
    const push = (t, v) => {
      const h = Buffer.alloc(4);
      h.writeUInt16BE(t, 0);
      h.writeUInt16BE(v.length, 2);
      attrs.push(h, v, Buffer.alloc((4 - (v.length % 4)) % 4));
    };
    const reason = Buffer.from('Unauthorized');
    const errVal = Buffer.alloc(4 + reason.length);
    errVal[2] = 4;
    errVal[3] = 1;
    reason.copy(errVal, 4);
    push(0x0009, errVal);
    push(0x0014, Buffer.from('probe.local'));
    push(0x0015, Buffer.from('0123456789abcdef'));
    const attrBuf = Buffer.concat(attrs);
    const head = Buffer.alloc(20);
    head.writeUInt16BE(0x0113, 0);
    head.writeUInt16BE(attrBuf.length, 2);
    head.writeUInt32BE(0x2112a442, 4);
    msg.copy(head, 8, 8, 20);
    sock.send(Buffer.concat([head, attrBuf]), rinfo.port, rinfo.address);
  });
  return new Promise((resolve) => {
    sock.bind(0, '127.0.0.1', () => resolve({ port: sock.address().port, result, close: () => sock.close() }));
  });
}

if (await udpLoopbackWorks()) {
  const stub = await startStubTurn();
  const pc = new RTCPeerConnection({
    iceServers: [{ urls: `turn:127.0.0.1:${stub.port}`, username: USERNAME, credential: CREDENTIAL }],
  });
  pc.createDataChannel('probe');
  await pc.createOffer();
  const seen = await stub.result;
  stub.close();
  try { pc.close(); } catch {}
  check('live TURN Allocate carries the full colon username', () => {
    assert.ok(seen.allocates > 0, 'stub saw no Allocate request');
    assert.deepEqual(seen.usernames, [USERNAME]);
  });
} else if (process.env.REQUIRE_TURN_CAPTURE === '1') {
  failures++;
  console.error('FAIL - live TURN capture required but UDP loopback is unavailable');
} else {
  console.log('skip - live TURN capture (UDP loopback unavailable in this environment)');
}

if (failures > 0) {
  console.error(`turn-credentials test: ${failures} failure(s)`);
  process.exit(1);
}
console.log('turn-credentials test: all checks passed');
// After a live capture the native library keeps background threads (and
// the stub-answered TURN retransmit timers) alive, which would hang a
// CI step until the job timeout: exit explicitly.
try { lib.cleanup(); } catch {}
process.exit(0);
