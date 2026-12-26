#!/usr/bin/env node
// Tests scripts/peer-endpoints-transform.mjs: rebuilding a stock-shaped
// bundle (generic placeholder hosts) from the committed bundle and
// transforming it must reproduce the committed bundle exactly; the transform
// is idempotent and fails loudly on a bundle of unexpected shape.
// Usage: node scripts/test-peer-endpoints-transform.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { transform } from './peer-endpoints-transform.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const peerDir = process.env.OPENBOT_PEER_DIR ?? path.join(here, '..', 'peer');
const committed = readFileSync(path.join(peerDir, 'openbot-peer.mjs'), 'utf8');

const s = committed.indexOf('// LOCAL PATCH (Stoa local patch): the account API and signal endpoints');
const e = committed.indexOf('var fingerprint = ');
assert.ok(s > 0 && e > s, 'committed bundle carries the transform output');
let stock = committed.slice(0, s)
  + 'var account7 = "https://api.example.invalid";\nvar signal = "wss://signal.example.invalid/v1/signal";\n'
  + committed.slice(e);
stock = stock
  .replace('bootstrap.signalUrl !== signal())', 'bootstrap.signalUrl !== signal)')
  .replace('apiUrl: account7(),', 'apiUrl: account7,')
  .replace('new URL(url).origin !== new URL(account7()).origin)', 'new URL(url).origin !== account7)')
  .replace('    process.env.STOA_OPENBOT_API_URL ??= "https://self-test.invalid";\n', '');

let failures = 0;
function check(name, fn) {
  try { fn(); console.log(`ok - ${name}`); } catch (err) { failures++; console.error(`FAIL - ${name}: ${err.message}`); }
}

check('stock-shaped bundle transforms to the committed bundle', () => {
  const r = transform(stock);
  assert.equal(r.changed, true);
  assert.equal(r.out, committed);
});
check('already-transformed bundle is left unchanged', () => {
  const r = transform(committed);
  assert.equal(r.changed, false);
  assert.equal(r.out, committed);
});
check('missing declaration pair fails loudly', () => {
  assert.throws(() => transform('var a = 1;\n'), /found 0/);
});
check('missing use site fails loudly', () => {
  assert.throws(() => transform(stock.replace('apiUrl: account7,', 'apiUrl: other,')), /api url/);
});
check('duplicated declaration pair fails loudly', () => {
  const pair = 'var account7 = "https://api.example.invalid";\nvar signal = "wss://signal.example.invalid/v1/signal";\n';
  assert.throws(() => transform(stock + pair), /found 2/);
});

process.exit(failures ? 1 : 0);
