// The whole sign-in and tool flow, offline, with the real OAuth library:
// Claude registers -> consent page -> GitHub (faked) -> token -> MCP calls.
// GitHub and Supabase are fake; the key-value store is in memory.
// Run: npm run test:tools   (needs `npm ci` first, for the OAuth library)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FakeKV } from './fake-kv.mjs';

const { default: worker, registrationPolicy } = await import('../src/index.js');

const BASE = 'https://tools.example.com';
const CLAUDE_CB = 'https://claude.ai/api/mcp/auth_callback';
const OWNER = '4242';
let githubUser = OWNER;
const rpc = [];

globalThis.fetch = async (input, init = {}) => {
  const url = typeof input === 'string' ? input : input.url;
  if (url === 'https://github.com/login/oauth/access_token') {
    const b = JSON.parse(init.body);
    assert.ok(b.code_verifier, 'GitHub code exchange uses PKCE');
    return Response.json({ access_token: 'gho_fake' });
  }
  if (url === 'https://api.github.com/user') return Response.json({ id: Number(githubUser) });
  if (url.includes('/auth/v1/token')) return Response.json({ access_token: `sb:${JSON.parse(init.body).email}`, expires_in: 3600 });
  if (url.includes('/rest/v1/rpc/')) {
    rpc.push({ fn: url.split('/rpc/')[1], auth: init.headers.authorization });
    if (url.endsWith('/ai_log')) return new Response(null, { status: 204 });
    return Response.json([{ id: 1, title: 'first' }]);
  }
  throw new Error(`unexpected fetch: ${url}`);
};

let limiterOk = true;
const env = {
  PUBLIC_URL: BASE, ALLOWED_GITHUB_ID: OWNER, SUPABASE_URL: 'https://ref.supabase.co',
  GITHUB_CLIENT_ID: 'gh-client', GITHUB_CLIENT_SECRET: 'gh-secret', SUPABASE_PUBLISHABLE_KEY: 'pk',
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
  githubUser = asUser;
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
  const gh = new URL(r.headers.get('location'));
  assert.equal(gh.origin + gh.pathname, 'https://github.com/login/oauth/authorize');
  r = await call(`/callback?${new URLSearchParams({ code: 'c', state: gh.searchParams.get('state') })}`, { headers: { cookie: cookies(r) } });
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

test('another GitHub account is refused at sign-in (access_denied) and the refusal is logged', async () => {
  const before = rpc.length;
  const r = await signIn(`${BASE}/mcp`, '999');
  assert.deepEqual(r, { error: 'access_denied' });
  await Promise.all(pending);
  assert.equal(rpc.slice(before).filter((x) => x.fn === 'ai_log').length, 1);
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

test('if the allowed account changes, old tokens stop working (403)', async () => {
  const t = await signIn(`${BASE}/mcp`, OWNER);
  env.ALLOWED_GITHUB_ID = '5555';
  const r = await mcp('/mcp', t.access_token, { jsonrpc: '2.0', id: 1, method: 'tools/list' });
  env.ALLOWED_GITHUB_ID = OWNER;
  assert.equal(r.status, 403);
});

test('a used or foreign consent form is refused with a page, not a redirect', async () => {
  const r = await call('/authorize', { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ handle: 'forged', decision: 'approve' }) });
  assert.equal(r.status, 400);
  assert.match(r.headers.get('content-type'), /text\/html/);
});
