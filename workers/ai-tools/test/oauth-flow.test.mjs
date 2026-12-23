// The whole sign-in and tool flow, offline, with the real OAuth library:
// Claude registers -> consent page -> Cloudflare Access (faked, with real signed ID tokens) -> token -> MCP calls.
// Access and Supabase are fake; the key-value store is in memory.
// Run: npm run test:tools   (needs `npm ci` first, for the OAuth library)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FakeKV } from './fake-kv.mjs';

const { default: worker, registrationPolicy } = await import('../src/index.js');

const BASE = 'https://tools.example.com';
const CLAUDE_CB = 'https://claude.ai/api/mcp/auth_callback';
const ACCESS = 'https://team.cloudflareaccess.com/cdn-cgi/access/sso/oidc/abc123';
const OWNER = 'owner@example.com';
const STAFF = { 'owner@example.com': '11111111-1111-1111-1111-111111111111' };   // active staff (fake database)
let signingInAs = OWNER;
let lastNonce = null;
const rpc = [];

// Fake Access: a real RSA key signs real ID tokens, so the Worker's checks run for real.
const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
const pub = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1' };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
async function idToken(email) {
  const now = Math.floor(Date.now() / 1000);
  const body = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ iss: ACCESS, aud: 'abc123', exp: now + 300, iat: now, nonce: lastNonce, email })}`;
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', kp.privateKey, new TextEncoder().encode(body));
  return `${body}.${Buffer.from(sig).toString('base64url')}`;
}

globalThis.fetch = async (input, init = {}) => {
  const url = typeof input === 'string' ? input : input.url;
  if (url === `${ACCESS}/token`) {
    const b = new URLSearchParams(init.body);
    assert.ok(b.get('code_verifier'), 'the Access code exchange uses PKCE');
    assert.equal(b.get('client_secret'), 'access-secret');
    return Response.json({ id_token: await idToken(signingInAs) });
  }
  if (url === `${ACCESS}/jwks`) return Response.json({ keys: [pub] });
  if (url.includes('/auth/v1/token')) return Response.json({ access_token: `sb:${JSON.parse(init.body).email}`, expires_in: 3600 });
  if (url.includes('/rest/v1/rpc/')) {
    const body = JSON.parse(init.body);
    rpc.push({ fn: url.split('/rpc/')[1], auth: init.headers.authorization, body });
    if (url.endsWith('/ai_log')) return new Response(null, { status: 204 });
    if (url.endsWith('/ai_whoami')) {
      const id = STAFF[body.p_staff];
      return id ? Response.json({ staff_id: id }) : Response.json({ code: '42501', message: 'not an active staff member' }, { status: 403 });
    }
    return Response.json([{ id: 1, title: 'first' }]);
  }
  throw new Error(`unexpected fetch: ${url}`);
};

let limiterOk = true;
const env = {
  PUBLIC_URL: BASE, ACCESS_OIDC_BASE: ACCESS, SUPABASE_URL: 'https://ref.supabase.co',
  ACCESS_CLIENT_SECRET: 'access-secret', SUPABASE_PUBLISHABLE_KEY: 'pk',
  READER_EMAIL: 'reader@example.com', READER_PASSWORD: 'r', WRITER_EMAIL: 'writer@example.com', WRITER_PASSWORD: 'w',
  OAUTH_KV: new FakeKV(), TOOLS_LIMITER: { limit: async () => ({ success: limiterOk }) },
};
const pending = [];
const ctx = { waitUntil: (p) => pending.push(p), passThroughOnException() {} };
const call = (path, init = {}) => worker.fetch(new Request(BASE + path, init), env, ctx);
const cookies = (r) => r.headers.getSetCookie().map((c) => c.split(';')[0]).join('; ');
const mcp = (path, token, body) => call(path, {
  method: 'POST',
  headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
  body: JSON.stringify(body),
});

let clientId;
async function register(redirectUris) {
  return call('/oauth/register', {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ client_name: 'Claude', redirect_uris: redirectUris, token_endpoint_auth_method: 'none', grant_types: ['authorization_code', 'refresh_token'] }),
  });
}

async function signIn(resource, asUser) {
  signingInAs = asUser;
  const verifier = 'v'.repeat(50);
  const challenge = Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))).toString('base64url');
  const q = new URLSearchParams({ response_type: 'code', client_id: clientId, redirect_uri: CLAUDE_CB, state: 's1', code_challenge: challenge, code_challenge_method: 'S256', resource });
  let r = await call(`/authorize?${q}`);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  const html = await r.text();
  const handle = html.match(/name="handle" value="([^"]+)"/)[1];
  r = await call('/authorize', { method: 'POST', headers: { cookie: cookies(r), 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle, decision: 'approve' }) });
  assert.equal(r.status, 302);
  const up = new URL(r.headers.get('location'));
  assert.equal(up.origin + up.pathname, `${ACCESS}/authorization`);
  lastNonce = up.searchParams.get('nonce');
  r = await call(`/callback?${new URLSearchParams({ code: 'c', state: up.searchParams.get('state') })}`, { headers: { cookie: cookies(r) } });
  assert.equal(r.status, 302);
  const back = new URL(r.headers.get('location'));
  if (back.searchParams.get('error')) return { error: back.searchParams.get('error') };
  r = await call('/oauth/token', {
    method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'authorization_code', code: back.searchParams.get('code'), client_id: clientId, redirect_uri: CLAUDE_CB, code_verifier: verifier, resource }),
  });
  assert.equal(r.status, 200);
  return r.json();
}

test('without a token, both addresses answer 401 and point to their sign-in metadata', async () => {
  for (const p of ['/mcp', '/mcp-read']) {
    const r = await call(p, { method: 'POST' });
    assert.equal(r.status, 401);
    assert.match(r.headers.get('www-authenticate'), new RegExp(`oauth-protected-resource${p}"`));
  }
});

test('the sign-in server advertises registration, token and authorize addresses', async () => {
  const m = await (await call('/.well-known/oauth-authorization-server')).json();
  assert.equal(m.registration_endpoint, `${BASE}/oauth/register`);
  assert.equal(m.authorization_endpoint, `${BASE}/authorize`);
});

test('only Claude can register: any other redirect address is refused', async () => {
  assert.equal((await register(['https://evil.example/cb'])).status, 403);
  assert.equal((await register([CLAUDE_CB, 'https://evil.example/cb'])).status, 403);
  assert.deepEqual(registrationPolicy({ clientMetadata: { redirect_uris: ['https://claude.com/api/mcp/auth_callback'] } }), undefined);
  const r = await register([CLAUDE_CB]);
  assert.equal(r.status, 201);
  clientId = (await r.json()).client_id;
});

test('the owner signs in for /mcp and gets all six tools', async () => {
  const t = await signIn(`${BASE}/mcp`, OWNER);
  assert.ok(t.access_token && t.refresh_token);
  const list = await (await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
  assert.deepEqual(list.result.tools.map((x) => x.name), ['describe', 'query', 'add', 'edit', 'delete', 'undo']);
  const q = await (await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'query', arguments: { table: 'sample_items' } } })).json();
  assert.equal(q.result.isError, undefined);
  await Promise.all(pending);
  assert.deepEqual(rpc.slice(-2).map((x) => x.fn), ['ai_query', 'ai_log']);
  // the /mcp token does not open the read-only address
  assert.equal((await mcp('/mcp-read', t.access_token, { jsonrpc: '2.0', id: 3, method: 'tools/list' })).status, 401);
});

test('a token for /mcp-read lists only describe and query, and does not open /mcp', async () => {
  const t = await signIn(`${BASE}/mcp-read`, OWNER);
  const list = await (await mcp('/mcp-read', t.access_token, { jsonrpc: '2.0', id: 1, method: 'tools/list' })).json();
  assert.deepEqual(list.result.tools.map((x) => x.name), ['describe', 'query']);
  const add = await (await mcp('/mcp-read', t.access_token, { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'add', arguments: { table: 'sample_items', values: { title: 'x' } } } })).json();
  assert.ok(add.error);
  assert.equal((await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 3, method: 'tools/list' })).status, 401);
});

test('someone who is not active staff is refused at sign-in (access_denied); the refusal is logged without their email', async () => {
  const before = rpc.length;
  const r = await signIn(`${BASE}/mcp`, 'stranger@example.com');
  assert.deepEqual(r, { error: 'access_denied' });
  await Promise.all(pending);
  const logs = rpc.slice(before).filter((x) => x.fn === 'ai_log');
  assert.equal(logs.length, 1);
  assert.equal(logs[0].body.p_actor, 'unknown');
  assert.doesNotMatch(JSON.stringify(logs[0].body), /stranger/);
});

test('emails are matched in lower case: Access may send them in any case', async () => {
  const t = await signIn(`${BASE}/mcp`, 'Owner@Example.COM');
  assert.ok(t.access_token);
});

test('over the rate limit: 429, and the database is not called', async () => {
  const t = await signIn(`${BASE}/mcp`, OWNER);
  limiterOk = false;
  const before = rpc.length;
  const r = await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'describe', arguments: {} } });
  limiterOk = true;
  assert.equal(r.status, 429);
  assert.equal(rpc.length, before);
});

test('every tool call names the staff member for the database, and the log holds only their staff id', async () => {
  const t = await signIn(`${BASE}/mcp`, OWNER);
  const before = rpc.length;
  await (await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'describe', arguments: {} } })).json();
  await Promise.all(pending);
  const [toolCall, logCall] = rpc.slice(before);
  assert.equal(toolCall.fn, 'ai_describe');
  assert.equal(toolCall.body.p_staff, OWNER);
  assert.equal(logCall.body.p_actor, STAFF[OWNER]);
  assert.doesNotMatch(JSON.stringify(logCall.body), /owner@example/);
});

test('a used or foreign consent form is refused with a page, not a redirect', async () => {
  const r = await call('/authorize', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle: 'forged', decision: 'approve' }) });
  assert.equal(r.status, 400);
  assert.match(r.headers.get('content-type'), /text\/html/);
});
