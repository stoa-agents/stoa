// Run in the shipping image with networking disabled. Keep Stoa, the peer's
// watch protocol, command dispatch, SDK routes and decoders real. Only the
// connection to the remote host is replaced in a disposable copy of the bundle.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { mkdirSync, readFileSync, symlinkSync, writeFileSync } from 'node:fs';
import { setTimeout as delay } from 'node:timers/promises';

// Injected into the peer, so all host state lives in its watch process.
async function invoke(sdk, query, emit, signal, serve) {
  assert.equal(query.op, 'watch');
  const agentId = 'a1';
  const messages = [];
  const request = async (method, path, decode, body) => {
    if (method === 'POST' && path === AGENT_TASKS_ROUTES.list) {
      assert.equal(body.agentId, agentId);
      return decode({ agentId, tasks: [], limit: 1 });
    }
    if (method === 'POST' && path === TEAM_API_ROUTES.agent.messages(agentId)) {
      assert.equal(messages.length, 0);
      // Sending creates the main chat. Simulate 1,600 subsequent replies.
      for (let i = 0; i <= 1600; i++) {
        messages.push({
          id: 'm' + i, author: i ? 'assistant' : 'user', status: 'completed',
          text: i ? String(i).padEnd(2100, '.') : body.text,
          createdAt: new Date(i * 1000).toISOString(),
        });
      }
      assert.ok(Buffer.byteLength(JSON.stringify(messages)) > 3 * 1024 * 1024);
      return decode({ messageId: messages[0].id, deliveries: [] });
    }
    const [route, search] = path.split('?');
    assert.equal(method, 'GET');
    assert.equal(route, TEAM_API_ROUTES.agent.conversationPage(agentId));
    const params = new URLSearchParams(search);
    assert.equal(params.get('limit'), '100');
    const before = params.get('before');
    const end = before === null ? messages.length : messages.findIndex(m => m.id === before);
    assert.ok(end >= 0);
    const start = Math.max(0, end - 100);
    return decode({
      agentId, threadId: 'main', messages: messages.slice(start, end),
      pageInfo: { hasOlder: start > 0, olderCursor: start ? messages[start].id : null },
    });
  };
  await emit({ trigger: 'sync', rooms: [] });
  await serve(command => callHost(sdk, request, { capabilities: [sdk.taskCapability] }, command));
}

const peer = readFileSync('/opt/openbot-peer/openbot-peer.mjs', 'utf8');
const start = peer.indexOf('async function invoke(');
const end = peer.indexOf('async function callHost(', start);
assert.ok(start > 0 && end > start, 'peer transport boundary changed');
symlinkSync('/opt/openbot-peer/node_modules', '/tmp/node_modules');
writeFileSync('/tmp/mock-peer.mjs', "import assert from 'node:assert/strict';\n"
  + peer.slice(0, start) + invoke.toString() + '\n' + peer.slice(end));

const key = randomUUID();
const base = 'http://127.0.0.1:18765';
mkdirSync('/tmp/secrets', { mode: 0o700 });
const secret = (name, value) => writeFileSync('/tmp/secrets/' + name, value, { mode: 0o600 });
secret('session', 'fixture');
secret('policy.json', JSON.stringify({ hosts: { probehost: { fingerprint: 'a'.repeat(64) } } }));
secret('static-keys.json', JSON.stringify([{
  name: 'probe', scopes: ['openbot'], key_sha256: createHash('sha256').update(key).digest('hex'),
}]));
const stoa = spawn('/usr/local/bin/stoa', [], {
  stdio: ['ignore', 'ignore', 'inherit'],
  env: {
    ...process.env, RUST_LOG: 'warn',
    STOA_BIND: '127.0.0.1:18765', STOA_BASE_URL: base, STOA_ALLOWED_HOSTS: '127.0.0.1',
    STOA_DATA_DIR: '/tmp/data', STOA_SECRETS_DIR: '/tmp/secrets',
    STOA_OPENBOT_POLICY_PATH: '/tmp/secrets/policy.json', STOA_OPENBOT_STATE_DIR: '/tmp/data/openbot',
    STOA_OPENBOT_SESSION_CREDENTIAL_REF: 'session', STOA_OPENBOT_PEER_BINARY: '/tmp/mock-peer.mjs',
    STOA_OPENBOT_API_URL: 'https://api.example.test', STOA_OPENBOT_SIGNAL_URL: 'wss://signal.example.test/v1/signal',
  },
});

async function call(name, args = {}) {
  const params = { name: 'openbot.' + name, arguments: { host_id: 'probehost', agent_id: 'a1', ...args } };
  const response = await fetch(base + '/mcp', {
    method: 'POST', signal: AbortSignal.timeout(30000),
    headers: { authorization: 'Bearer ' + key, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params }),
  });
  assert.equal(response.status, 200);
  const { result, error } = await response.json();
  assert.ok(result?.structuredContent, name + ': ' + JSON.stringify(error));
  return result.structuredContent;
}
try {
  for (let i = 0; i < 100; i++) {
    if (await fetch(base + '/healthz').then(r => r.ok, () => false)) break;
    await delay(100);
  }
  assert.deepEqual((await call('list_threads')).tasks, []);
  const receipt = await call('send_message', { request_id: randomUUID(), text: 'hello' });
  assert.equal(receipt.messageId, 'm0');
  const { tasks } = await call('list_threads');
  assert.equal(tasks.length, 1);
  assert.equal(tasks[0].main, true);
  assert.equal(tasks[0].id, null);
  assert.equal(tasks[0].threadId, 'main');
  const recent = await call('read_messages');
  assert.equal(recent.threadId, tasks[0].threadId);
  assert.equal(recent.moreInSnapshot, true);
  assert.deepEqual(recent.messages.map(m => m.id), Array.from({ length: 10 }, (_, i) => 'm' + (1591 + i)));
  // The receipt is on the oldest page. Reaching it requires all 17 requests.
  const replies = await call('read_messages', { after_message_id: receipt.messageId, limit: 2 });
  assert.deepEqual(replies.messages.map(m => m.id), ['m1', 'm2']);
  console.log('openbot probe OK: main chat created by send, listed and read across 17 pages');
} finally {
  stoa.kill();
}
