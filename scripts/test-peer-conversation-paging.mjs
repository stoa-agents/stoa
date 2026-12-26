#!/usr/bin/env node
// Tests for the paged main-conversation read and the request failure
// classes in the vendored OpenBot peer.
//
// The unpaged conversation route returns the whole snapshot in one
// response, which fails for large conversations. The patched peer reads
// the main conversation page by page (conversation-page, limit and
// before) and assembles it oldest to newest. This test extracts that
// region from the bundle (the same technique as the other peer tests)
// and drives it with a fake host route that pages like the real one.
//
// Usage: node scripts/test-peer-conversation-paging.mjs
// Env:   OPENBOT_PEER_DIR (default: ../peer relative to this script)
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const peerDir = process.env.OPENBOT_PEER_DIR
  ?? path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'peer');
const bundle = readFileSync(path.join(peerDir, 'openbot-peer.mjs'), 'utf8');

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
async function checkAsync(name, fn) {
  try {
    await fn();
    console.log(`ok - ${name}`);
  } catch (err) {
    failures++;
    console.error(`FAIL - ${name}: ${err.message}`);
  }
}

// ---------- extract the paged-read region ----------
const startMarker = '// LOCAL PATCH (Stoa local patch): paged main-conversation read and';
const endMarker = '// LOCAL PATCH end: paged main-conversation read.';
const start = bundle.indexOf(startMarker);
const end = bundle.indexOf(endMarker);
assert.notEqual(start, -1, 'extraction start marker missing (bundle drift or patch lost?)');
assert.notEqual(end, -1, 'extraction end marker missing (bundle drift or patch lost?)');
const region = bundle.slice(start, end);

// Stubs for the bundle externals the region references. The tolerant
// decoder has its own test; here it only keeps the fields the paging needs.
const stubs = `
class Refusal extends Error {}
const TEAM_API_ROUTES = { agent: { conversationPage: (id) => "/v1/agents/" + id + "/conversation-page" } };
function tolerantConversationWithReadState(value) {
  if (!value || typeof value !== "object" || !Array.isArray(value.messages))
    throw new Refusal("invalid_response");
  return {
    agentId: value.agentId,
    threadId: value.threadId ?? null,
    activeTurnId: value.activeTurnId ?? null,
    revision: value.revision ?? 0,
    messages: value.messages,
    ...(value.readState !== undefined ? { readState: value.readState } : {})
  };
}
`;
const api = new Function(`${stubs}\n${region}\nreturn { Refusal, readConversationPaged, conversationPageFetcher, threadsWithMain, listThreadsWithMain, refusalAnswer, requestFailure, CONVERSATION_PAGE_LIMIT };`)();
const { Refusal, readConversationPaged, conversationPageFetcher, threadsWithMain, listThreadsWithMain, refusalAnswer, requestFailure, CONVERSATION_PAGE_LIMIT } = api;

// ---------- fake host: the conversation-page route ----------
// Messages are oldest to newest. A page holds the newest `limit` messages
// older than `before` (or the newest ones when there is no `before`), in
// ascending order. olderCursor is the id of the oldest message returned.
function fakeHost(total) {
  const messages = Array.from({ length: total }, (_, i) => ({
    id: `m${String(i).padStart(5, '0')}`,
    author: i % 2 ? 'assistant' : 'user',
    text: `message ${i}`,
    createdAt: new Date(Date.UTC(2026, 11, 1, 0, 0, i)).toISOString(),
    status: 'completed',
  }));
  const calls = [];
  const request = async (method, pathWithQuery) => {
    assert.equal(method, 'GET');
    const [route, query] = pathWithQuery.split('?');
    assert.equal(route, '/v1/agents/agent-1/conversation-page');
    const params = new URLSearchParams(query);
    const limit = Number(params.get('limit'));
    const before = params.get('before');
    calls.push({ limit, before });
    const end = before === null ? messages.length : messages.findIndex((m) => m.id === before);
    assert.ok(end >= 0, 'before must name a message in the conversation');
    const begin = Math.max(0, end - limit);
    const page = messages.slice(begin, end);
    return {
      agentId: 'agent-1',
      threadId: 'thread-main',
      activeTurnId: null,
      revision: total,
      messages: page,
      pageInfo: {
        hasOlder: begin > 0,
        olderCursor: begin > 0 && page.length ? page[0].id : null,
      },
    };
  };
  return { request, calls, messages };
}

function fetcherFor(host) {
  return conversationPageFetcher(host.request, 'agent-1');
}

// ---------- paging boundaries ----------
await checkAsync('empty conversation: one request, no messages', async () => {
  const host = fakeHost(0);
  const snapshot = await readConversationPaged(fetcherFor(host));
  assert.deepEqual(snapshot.messages, []);
  assert.equal(host.calls.length, 1);
});

await checkAsync('exactly one page: one request, every message', async () => {
  const host = fakeHost(CONVERSATION_PAGE_LIMIT);
  const snapshot = await readConversationPaged(fetcherFor(host));
  assert.equal(snapshot.messages.length, CONVERSATION_PAGE_LIMIT);
  assert.equal(host.calls.length, 1);
  assert.deepEqual(snapshot.messages.map((m) => m.id), host.messages.map((m) => m.id));
});

await checkAsync('one page plus one message: two requests, oldest message kept', async () => {
  const host = fakeHost(CONVERSATION_PAGE_LIMIT + 1);
  const snapshot = await readConversationPaged(fetcherFor(host));
  assert.equal(snapshot.messages.length, CONVERSATION_PAGE_LIMIT + 1);
  assert.equal(host.calls.length, 2);
  assert.equal(snapshot.messages[0].id, host.messages[0].id);
  assert.equal(host.calls[1].before, host.messages[1].id, 'second page starts before the first page');
  assert.deepEqual(snapshot.messages.map((m) => m.id), host.messages.map((m) => m.id));
});

await checkAsync('cursor at the oldest message: stops there, no gap or duplicate', async () => {
  const host = fakeHost(3 * CONVERSATION_PAGE_LIMIT + 7);
  const snapshot = await readConversationPaged(fetcherFor(host));
  const ids = snapshot.messages.map((m) => m.id);
  assert.equal(new Set(ids).size, ids.length, 'no duplicate messages');
  assert.deepEqual(ids, host.messages.map((m) => m.id), 'every message, in order');
  const last = host.calls.at(-1);
  assert.equal(last.limit, CONVERSATION_PAGE_LIMIT);
  assert.equal(host.calls.length, 4);
  // The final page was requested before the oldest message of the page
  // before it, and it reached message zero.
  assert.equal(snapshot.messages[0].id, 'm00000');
});

await checkAsync('the head keeps thread fields and readState of the newest page', async () => {
  const host = fakeHost(CONVERSATION_PAGE_LIMIT + 1);
  const snapshot = await readConversationPaged(fetcherFor(host));
  assert.equal(snapshot.agentId, 'agent-1');
  assert.equal(snapshot.threadId, 'thread-main');
  assert.equal(snapshot.revision, CONVERSATION_PAGE_LIMIT + 1);
});

await checkAsync('a repeated cursor is refused (no loop)', async () => {
  const stuck = async () => ({
    messages: [{ id: 'a' }],
    pageInfo: { hasOlder: true, olderCursor: 'a' },
  });
  await assert.rejects(readConversationPaged(stuck), (err) => err instanceof Refusal && err.message === 'invalid_response');
});

await checkAsync('an empty page that claims older messages is refused', async () => {
  const empty = async () => ({ messages: [], pageInfo: { hasOlder: true, olderCursor: 'x' } });
  await assert.rejects(readConversationPaged(empty), (err) => err instanceof Refusal && err.message === 'invalid_response');
});

await checkAsync('a page without pageInfo is refused', async () => {
  const bare = async () => ({ messages: [] });
  await assert.rejects(readConversationPaged(bare), (err) => err instanceof Refusal && err.message === 'invalid_response');
});

// ---------- failure classes ----------
check('HTTP failure: refusal carries the status, no body', () => {
  const refusal = requestFailure({ ok: true, status: 413, body: { secret: 'SECRET-BODY' } });
  assert.equal(refusal.message, 'request_failed');
  assert.equal(refusal.httpStatus, 413);
  assert.equal(refusal.failureClass, null);
  const answer = refusalAnswer(refusal);
  assert.deepEqual(answer, { error: 'request_failed', httpStatus: 413, failureClass: null });
  assert.equal(JSON.stringify(answer).includes('SECRET-BODY'), false);
});

check('transport failure: fixed class, the transport error text is dropped', () => {
  const refusal = requestFailure({ ok: false, error: 'socket closed: SECRET-TEXT' });
  assert.equal(refusal.httpStatus, null);
  assert.equal(refusal.failureClass, 'transport');
  const answer = refusalAnswer(refusal);
  assert.deepEqual(answer, { error: 'request_failed', httpStatus: null, failureClass: 'transport' });
  assert.equal(JSON.stringify(answer).includes('SECRET-TEXT'), false);
});

check('other refusals keep their code and gain no class', () => {
  assert.deepEqual(refusalAnswer(new Refusal('wrong_agent')), { error: 'wrong_agent' });
  assert.deepEqual(refusalAnswer(new Error('boom')), { error: 'remote_failed' });
});

// ---------- thread listing ----------
check('empty main conversation adds no thread entry', () => {
  const tasks = [{ id: 't1' }];
  assert.deepEqual(threadsWithMain(tasks, { messages: [], threadId: 'thread-main' }), tasks);
});

check('sent messages list the main conversation as a thread entry', () => {
  const page = {
    threadId: 'thread-main',
    messages: [
      { id: 'a', createdAt: '2026-12-01T00:00:00.000Z' },
      { id: 'b', createdAt: '2026-12-02T00:00:00.000Z' },
    ],
  };
  const listed = threadsWithMain([{ id: 't1', threadId: 'thread-1' }], page);
  assert.equal(listed.length, 2);
  assert.deepEqual(listed[1], {
    id: null,
    title: null,
    state: null,
    updatedAt: '2026-12-02T00:00:00.000Z',
    threadId: 'thread-main',
    main: true,
  });
});

await checkAsync('a failed main read still lists the real threads', async () => {
  const tasks = [{ id: 't1' }];
  const failing = async () => { throw requestFailure({ ok: true, status: 500 }); };
  assert.deepEqual(await listThreadsWithMain(tasks, failing), tasks);
  const page = { threadId: 'thread-main', messages: [{ id: 'a', createdAt: '2026-12-01T00:00:00.000Z' }] };
  const listed = await listThreadsWithMain(tasks, async () => page);
  assert.equal(listed.length, 2);
  assert.equal(listed[1].main, true);
});

if (failures > 0) {
  console.error(`conversation-paging test: ${failures} failure(s)`);
  process.exit(1);
}
console.log('conversation-paging test: all checks passed');
