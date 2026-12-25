#!/usr/bin/env node
// Regression test for the tolerant conversation decoder.
//
// The stock peer validator (isConversationWithReadState) is
// all-or-nothing: one message carrying a field shape the bundled
// contracts do not recognize makes the whole conversation unreadable
// (seen with real agents). The local patch adds
// tolerantConversationWithReadState: strict envelope, per-message
// repair (invalid optional fields dropped, core kept), and a visible
// placeholder for messages whose core cannot be salvaged.
//
// The peer bundle is a program, not a library, so this test extracts
// the contracts region (primitives through the patched decoder) into a
// temp module — the same extraction technique as
// test-peer-turn-credentials.mjs — and drives it with synthetic
// payloads.
//
// Usage: node scripts/test-peer-conversation-tolerance.mjs
// Env:   OPENBOT_PEER_DIR (default: ../peer relative to this script)
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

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

// ---------- extract the contracts region + patched decoder ----------
const startMarker = 'function runtimeTag(value)';
const endMarker = '\nfunction isAgentTaskLimit(value)';
const start = bundle.indexOf(startMarker);
const end = bundle.indexOf(endMarker);
assert.notEqual(start, -1, 'extraction start marker missing (bundle drift?)');
assert.notEqual(end, -1, 'extraction end marker missing (bundle drift?)');
const region = bundle.slice(start, end);
assert.ok(
  region.includes('LOCAL PATCH (Stoa local patch)'),
  'patched decoder missing from the bundle (patch lost in a rebundle?)',
);

const stubs = `
// stubs for bundle externals referenced inside the extracted region
class Refusal extends Error { constructor(code) { super(code); this.code = code; } }
const __toESM = (mod) => mod;
const require_emoji_regex = () => ({ default: () => /^\\p{Extended_Pictographic}$/u });
`;
const dir = mkdtempSync(path.join(tmpdir(), 'conv-tolerance-'));
const modulePath = path.join(dir, 'region.mjs');
writeFileSync(modulePath, stubs + region + `
export { isConversationWithReadState, tolerantConversationWithReadState };
`);
const { isConversationWithReadState, tolerantConversationWithReadState } =
  await import(pathToFileURL(modulePath).href);

// ---------- fixtures ----------
const goodMessage = {
  id: 'msg-1',
  text: 'hello there',
  createdAt: '2026-12-20T00:00:00.000Z',
  author: 'assistant',
  status: 'completed',
};
const goodConversation = {
  agentId: 'agent-1',
  threadId: null,
  activeTurnId: null,
  revision: 7,
  messages: [goodMessage],
  readState: { unreadCount: 0, firstUnreadMessageId: null, throughMessageId: null },
};

// ---------- checks ----------
check('stock validator accepts the well-formed conversation', () => {
  assert.equal(isConversationWithReadState(goodConversation), true);
});

check('tolerant decoder returns a well-formed conversation unchanged', () => {
  assert.deepEqual(tolerantConversationWithReadState(goodConversation), goodConversation);
});

check('one bad optional field no longer kills the conversation', () => {
  const poisoned = {
    ...goodConversation,
    messages: [
      { ...goodMessage, id: 'msg-2', text: 'with a bogus reaction', reaction: 42 },
      { ...goodMessage, id: 'msg-3', text: 'plain follow-up' },
    ],
  };
  assert.equal(isConversationWithReadState(poisoned), false, 'precondition: stock rejects it');
  const out = tolerantConversationWithReadState(poisoned);
  assert.equal(out.messages.length, 2);
  assert.equal(out.messages[0].text, 'with a bogus reaction');
  assert.equal(out.messages[0].reaction, undefined, 'bogus field dropped, message kept');
  assert.equal(out.messages[1].text, 'plain follow-up');
});

check('oversized exchange summary is dropped, message text survives', () => {
  const deliveries = Array.from({ length: 500 }, (_, i) => ({
    id: `d-${i}`, recipientAgentId: 'agent-2', status: 'queued', position: 1, error: null,
  }));
  const poisoned = {
    ...goodConversation,
    messages: [{
      ...goodMessage,
      id: 'msg-4',
      text: 'delivery report',
      exchange: {
        direction: 'outgoing', messageId: 'msg-4', senderAgentId: 'agent-1',
        recipientAgentIds: ['agent-2'], replyToMessageId: null, deliveries,
      },
    }],
  };
  assert.equal(isConversationWithReadState(poisoned), false, 'precondition: stock rejects it');
  const out = tolerantConversationWithReadState(poisoned);
  assert.equal(out.messages[0].text, 'delivery report');
  assert.equal(out.messages[0].exchange, undefined);
});

check('unsalvageable core becomes a visible placeholder, count preserved', () => {
  const broken = {
    ...goodConversation,
    messages: [
      { ...goodMessage, id: 'msg-5', text: 'before' },
      { id: 'msg-6', text: null, createdAt: '2026-12-20T00:01:00.000Z', author: 'assistant', status: 'completed' },
      { ...goodMessage, id: 'msg-7', text: 'after' },
    ],
  };
  assert.equal(isConversationWithReadState(broken), false, 'precondition: stock rejects it');
  const out = tolerantConversationWithReadState(broken);
  assert.equal(out.messages.length, 3);
  assert.equal(out.messages[0].text, 'before');
  assert.match(out.messages[1].text, /message omitted/);
  assert.equal(out.messages[1].id, 'msg-6', 'placeholder keeps the original id when valid');
  assert.equal(out.messages[2].text, 'after');
});

check('envelope stays strict: non-array messages still refused', () => {
  assert.throws(
    () => tolerantConversationWithReadState({ ...goodConversation, messages: 'nope' }),
    (err) => err.code === 'invalid_response',
  );
  assert.throws(
    () => tolerantConversationWithReadState({ messages: [] }),
    (err) => err.code === 'invalid_response',
  );
});

check('invalid readState is dropped instead of failing the read', () => {
  const out = tolerantConversationWithReadState({ ...goodConversation, readState: { unreadCount: -1 } });
  assert.equal(out.readState, undefined);
  assert.equal(out.messages.length, 1);
});

if (failures > 0) {
  console.error(`conversation-tolerance test: ${failures} failure(s)`);
  process.exit(1);
}
console.log('conversation-tolerance test: all checks passed');
