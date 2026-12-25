#!/usr/bin/env node
// The vendored peer carries no built-in OpenBot endpoints: the host passes
// the account API and signal URLs in the environment at runtime, and a call
// without them is refused. Usage: node scripts/test-peer-endpoints.mjs
// Env:   OPENBOT_PEER_DIR (default: ../peer relative to this script)
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const peerDir = process.env.OPENBOT_PEER_DIR ?? path.join(here, '..', 'peer');
const bundle = path.join(peerDir, 'openbot-peer.mjs');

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

// A preload that records the first outbound fetch URL and then fails it, so
// the test sees where the peer would have connected without any network.
const work = mkdtempSync(path.join(tmpdir(), 'peer-endpoints-'));
const log = path.join(work, 'fetch.log');
const preload = path.join(work, 'record-fetch.mjs');
writeFileSync(preload, `
import { appendFileSync } from 'node:fs';
globalThis.fetch = async (url) => {
  appendFileSync(${JSON.stringify(log)}, String(url) + '\\n');
  throw new Error('offline');
};
`);

function run(input, env) {
  const r = spawnSync('node', ['--import', preload, bundle], {
    input,
    env: { PATH: process.env.PATH, ...env },
    encoding: 'utf8',
    timeout: 30000,
  });
  let answer = null;
  try { answer = JSON.parse(r.stdout); } catch { /* leave null */ }
  return { answer, stdout: r.stdout, stderr: r.stderr };
}
const hosts = JSON.stringify({ op: 'hosts', token: 'test-token' });
const fetched = () => { try { return readFileSync(log, 'utf8'); } catch { return ''; } };

check('bundle has no built-in vendor endpoints', () => {
  const text = readFileSync(bundle, 'utf8');
  assert.ok(!/ob-(api|signal)\.[a-z0-9-]+\.com/i.test(text), 'vendor hostname found in the bundle');
});

check('self-test needs no endpoints', () => {
  const r = run('self-test', {});
  assert.equal(r.answer?.ready, true, r.stdout + r.stderr);
});

check('without endpoints the call is refused and nothing is fetched', () => {
  const r = run(hosts, {});
  assert.deepEqual(r.answer, { error: 'endpoint_not_configured' }, r.stdout + r.stderr);
  assert.equal(fetched(), '');
});

check('a non-https account URL is refused', () => {
  const r = run(hosts, {
    STOA_OPENBOT_API_URL: 'http://api.example.test',
    STOA_OPENBOT_SIGNAL_URL: 'wss://sig.example.test/v1/signal',
  });
  assert.equal(r.answer?.error, 'endpoint_not_configured', r.stdout + r.stderr);
});

check('the account URL comes from the environment', () => {
  const r = run(hosts, {
    STOA_OPENBOT_API_URL: 'https://api.example.test/',
    STOA_OPENBOT_SIGNAL_URL: 'wss://sig.example.test/v1/signal',
  });
  assert.equal(r.answer?.error, 'remote_failed', r.stdout + r.stderr);
  const urls = fetched().trim().split('\n');
  assert.ok(urls[0].startsWith('https://api.example.test/'), urls[0]);
  assert.ok(!urls[0].includes('//api.example.test//'), urls[0]);
});

if (failures) process.exit(1);
