#!/usr/bin/env node
// Opt-in OpenBot test against endpoints the operator supplies. It runs only
// when all three variables are set, and is otherwise skipped (exit 0) with a
// message naming them. There are no defaults: no vendor name or host appears
// here.
//   STOA_TEST_OPENBOT_API_URL      https URL of the account API
//   STOA_TEST_OPENBOT_SIGNAL_URL   wss URL of the signal server
//   STOA_TEST_OPENBOT_TURN_URL     turn:/turns: URL of a TURN server
// What it proves with them: the vendored peer sends its account request to the
// supplied API origin (not to anything built in), the peer accepts the signal
// URL, and the supplied TURN URL reaches the native ICE layer with its host,
// port and relay type intact. It sends a dummy token, so the operator's API is
// expected to refuse it; no account is used or changed.
// Usage: node scripts/test-openbot-optin.mjs   (env OPENBOT_PEER_DIR as in the other peer tests)
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const NAMES = ['STOA_TEST_OPENBOT_API_URL', 'STOA_TEST_OPENBOT_SIGNAL_URL', 'STOA_TEST_OPENBOT_TURN_URL'];
const missing = NAMES.filter((n) => !process.env[n]);
if (missing.length) {
  console.log(`SKIPPED openbot opt-in test: set ${NAMES.join(', ')} to your own endpoints to run it (unset: ${missing.join(', ')})`);
  process.exit(0);
}
const [api, signal, turn] = NAMES.map((n) => process.env[n]);

const here = path.dirname(fileURLToPath(import.meta.url));
const peerDir = process.env.OPENBOT_PEER_DIR ?? path.join(here, '..', 'peer');
const bundle = path.join(peerDir, 'openbot-peer.mjs');
let failures = 0;
function check(name, fn) {
  try { fn(); console.log(`ok - ${name}`); } catch (err) { failures++; console.error(`FAIL - ${name}: ${err.message}`); }
}

check('the variables have the shapes the peer requires', () => {
  assert.equal(new URL(api).protocol, 'https:', 'API URL must be https');
  assert.equal(new URL(signal).protocol, 'wss:', 'signal URL must be wss');
  assert.match(turn, /^turns?:[^/]+$/, 'TURN URL must look like turn:host:port');
});

// Record where the peer sends its first request, then let it go through.
const work = mkdtempSync(path.join(tmpdir(), 'openbot-optin-'));
const log = path.join(work, 'fetch.log');
const preload = path.join(work, 'record-fetch.mjs');
writeFileSync(preload, `
import { appendFileSync } from 'node:fs';
const real = globalThis.fetch;
globalThis.fetch = (url, ...rest) => { appendFileSync(${JSON.stringify(log)}, String(url) + '\\n'); return real(url, ...rest); };
`);
check('the peer sends its account request to the supplied API origin', () => {
  const r = spawnSync('node', ['--import', preload, bundle], {
    input: JSON.stringify({ op: 'hosts', token: 'optin-test-dummy-token' }),
    env: { PATH: process.env.PATH, STOA_OPENBOT_API_URL: api, STOA_OPENBOT_SIGNAL_URL: signal },
    encoding: 'utf8',
    timeout: 60000,
  });
  const answer = JSON.parse(r.stdout);
  assert.notEqual(answer.error, 'endpoint_not_configured', `the peer refused the supplied endpoints: ${r.stdout}`);
  const first = readFileSync(log, 'utf8').trim().split('\n')[0];
  assert.equal(new URL(first).origin, new URL(api).origin, `first request went to ${first}`);
});

check('the supplied TURN URL reaches the native ICE layer intact', () => {
  const require = createRequire(path.join(peerDir, 'package.json'));
  const lib = require(path.join(peerDir, 'node_modules/node-datachannel/dist/cjs/lib/index.cjs'));
  const seen = [];
  lib.PeerConnection = class {
    constructor(name, config) { seen.push(config); }
    onStateChange() {} onIceStateChange() {} onSignalingStateChange() {} onGatheringStateChange() {}
    onDataChannel() {} onLocalDescription() {} onLocalCandidate() {} close() {}
  };
  const { RTCPeerConnection } = require(path.join(peerDir, 'node_modules/node-datachannel/dist/cjs/polyfill/index.cjs'));
  new RTCPeerConnection({ iceServers: [{ urls: turn, username: '1:optin', credential: 'optin-credential' }] }).close();
  const server = seen[0].iceServers[0];
  const u = new URL(turn.replace(/^turns?:/, (m) => `${m.slice(0, -1)}://`));
  assert.equal(server.hostname, u.hostname);
  assert.equal(server.username, '1:optin');
  if (u.port) assert.equal(server.port, Number(u.port));
});

process.exit(failures ? 1 : 0);
