#!/usr/bin/env node
// Client harness for scripts/walkthrough.sh: reaches a running Stoa three ways
// and calls one tool with each token.
//   static key        a bearer key straight from the registry
//   machine client    created at runtime with admin.create_machine_client, then
//                     the client_credentials grant
//   DCR + PKCE        dynamic client registration, authorization code with PKCE
//                     through the local sign-in form, then the token exchange
// Environment: WT_BASE, WT_ADMIN_KEY, WT_USER, WT_PASS. WT_BREAK=static|machine|dcr
// sabotages that method's credential, so the script must then exit non-zero.
// Exits 0 only if all three methods succeed and the tool result is as asserted.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import http from 'node:http';

const base = new URL(process.env.WT_BASE ?? 'http://127.0.0.1:18765');
const adminKey = process.env.WT_ADMIN_KEY ?? '';
const user = process.env.WT_USER ?? '';
const pass = process.env.WT_PASS ?? '';
const sabotage = process.env.WT_BREAK ?? '';
const REDIRECT = 'http://127.0.0.1:8123/callback';

// node:http rather than fetch: the sign-in form checks the Origin header, which
// fetch will not let a script set.
function request(method, path, { headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: base.hostname, port: base.port, method, path, headers },
      (res) => {
        let text = '';
        res.setEncoding('utf8');
        res.on('data', (c) => (text += c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, text }));
      },
    );
    req.on('error', reject);
    req.setTimeout(30000, () => req.destroy(new Error('timeout')));
    if (body !== undefined) req.write(body);
    req.end();
  });
}

const form = (o) => new URLSearchParams(o).toString();
const formHeaders = { 'content-type': 'application/x-www-form-urlencoded' };

async function rpc(token, method, params, id = 1) {
  const res = await request('POST', '/mcp', {
    headers: {
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      authorization: `Bearer ${token}`,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
  });
  assert.equal(res.status, 200, `${method}: HTTP ${res.status} ${res.text.slice(0, 200)}`);
  const data = res.text.startsWith('event:') || res.text.startsWith('data:')
    ? res.text.split('\n').find((l) => l.startsWith('data:')).slice(5)
    : res.text;
  const v = JSON.parse(data);
  assert.equal(v.error, undefined, `${method}: ${JSON.stringify(v.error)}`);
  return v.result;
}

// The same assertion for every method: the tool is listed and returns a
// structured result of the expected shape.
async function useToken(token) {
  const tools = await rpc(token, 'tools/list', {});
  assert.ok(tools.tools.some((t) => t.name === 'knock.list_subscribers'), 'tool not listed');
  const out = await rpc(token, 'tools/call', { name: 'knock.list_subscribers', arguments: {} });
  assert.ok(!out.isError, `tool error: ${JSON.stringify(out)}`);
  assert.ok(Array.isArray(out.structuredContent?.subscribers), `unexpected result: ${JSON.stringify(out)}`);
}

async function staticKey() {
  await useToken(sabotage === 'static' ? `${adminKey}-wrong` : adminKey);
}

async function machineClient() {
  const made = await rpc(adminKey, 'tools/call', {
    name: 'admin.create_machine_client',
    arguments: { name: 'walkthrough-machine', scopes: ['knock.send'] },
  });
  const { client_id, client_secret } = made.structuredContent;
  assert.ok(client_id && client_secret, 'no machine client created');
  const res = await request('POST', '/token', {
    headers: formHeaders,
    body: form({
      grant_type: 'client_credentials',
      client_id,
      client_secret: sabotage === 'machine' ? `${client_secret}-wrong` : client_secret,
      scope: 'knock.send',
    }),
  });
  assert.equal(res.status, 200, `client_credentials: HTTP ${res.status} ${res.text.slice(0, 200)}`);
  await useToken(JSON.parse(res.text).access_token);
}

const hidden = (html, name) => {
  const m = html.match(new RegExp(`name="${name}" value="([^"]*)"`));
  assert.ok(m, `no ${name} in the sign-in page`);
  return m[1];
};

async function dcrPkce() {
  const reg = await request('POST', '/register', {
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      redirect_uris: [REDIRECT],
      client_name: 'walkthrough',
      token_endpoint_auth_method: 'none',
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
    }),
  });
  assert.ok([200, 201].includes(reg.status), `register: HTTP ${reg.status} ${reg.text.slice(0, 200)}`);
  const clientId = JSON.parse(reg.text).client_id;
  assert.ok(clientId, 'no client_id from registration');

  const verifier = crypto.randomBytes(48).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const state = crypto.randomBytes(8).toString('hex');
  const auth = await request(
    'GET',
    `/authorize?${form({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: REDIRECT,
      state,
      scope: 'knock.send',
      code_challenge: challenge,
      code_challenge_method: 'S256',
    })}`,
  );
  assert.equal(auth.status, 200, `authorize: HTTP ${auth.status} ${auth.text.slice(0, 200)}`);
  const login = await request('POST', '/authorize/login', {
    headers: { ...formHeaders, origin: base.origin },
    body: form({
      pending_id: hidden(auth.text, 'pending_id'),
      csrf: hidden(auth.text, 'csrf'),
      username: user,
      password: sabotage === 'dcr' ? `${pass}-wrong` : pass,
      decision: 'approve',
    }),
  });
  const location = login.headers.location ?? '';
  assert.ok(login.status >= 300 && login.status < 400 && location.startsWith(REDIRECT), `sign-in did not redirect to the client: HTTP ${login.status}`);
  const back = new URL(location);
  assert.equal(back.searchParams.get('state'), state, 'state was not echoed');
  const code = back.searchParams.get('code');
  assert.ok(code, 'no authorization code');
  const tok = await request('POST', '/token', {
    headers: formHeaders,
    body: form({
      grant_type: 'authorization_code',
      code,
      redirect_uri: REDIRECT,
      client_id: clientId,
      code_verifier: verifier,
    }),
  });
  assert.equal(tok.status, 200, `token: HTTP ${tok.status} ${tok.text.slice(0, 200)}`);
  await useToken(JSON.parse(tok.text).access_token);
}

let failed = 0;
for (const [name, fn] of [['static key', staticKey], ['machine client', machineClient], ['DCR + PKCE', dcrPkce]]) {
  try {
    await fn();
    console.log(`PASS ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}: ${e.message}`);
  }
}
process.exit(failed ? 1 : 0);
