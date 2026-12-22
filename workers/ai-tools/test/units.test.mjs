// Offline tests for the AI tools Worker's own code (no network, no database).
// Run: npm run test:tools
import { test, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { handleMcp } from '../src/mcp.js';
import { TOOLS, READ_TOOLS, ALL_TOOLS, callTool, _resetTokenCache } from '../src/tools.js';
import { isAllowedUser, githubAuthorizeUrl, challengeFor, newVerifier } from '../src/github.js';
import { consentPage, escape } from '../src/pages.js';

const H = { 'x-test': '1' };
const server = {
  name: 'test', version: '1', instructions: 'hi',
  tools: [TOOLS.describe.def],
  callTool: async () => ({ content: [{ type: 'text', text: 'done' }] }),
};
const post = (body, ct = 'application/json') => new Request('https://t.example/mcp', {
  method: 'POST', headers: { 'content-type': ct }, body: typeof body === 'string' ? body : JSON.stringify(body),
});

// ---------- MCP protocol
test('MCP: only POST (GET and DELETE are 405)', async () => {
  for (const method of ['GET', 'DELETE']) {
    const r = await handleMcp(new Request('https://t.example/mcp', { method }), server, H);
    assert.equal(r.status, 405);
  }
});

test('MCP: initialize agrees on a supported protocol version', async () => {
  const r = await handleMcp(post({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }), server, H);
  const j = await r.json();
  assert.equal(j.result.protocolVersion, '2025-06-18');
  assert.equal(r.headers.get('x-test'), '1');
  const r2 = await handleMcp(post({ jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '1999-01-01' } }), server, H);
  assert.equal((await r2.json()).result.protocolVersion, '2026-07-28');
});

test('MCP: notifications get 202 and no body', async () => {
  const r = await handleMcp(post({ jsonrpc: '2.0', method: 'notifications/initialized' }), server, H);
  assert.equal(r.status, 202);
  assert.equal(await r.text(), '');
});

test('MCP: batches, bad JSON, wrong content type and unknown methods are refused', async () => {
  assert.equal((await handleMcp(post([{ jsonrpc: '2.0', id: 1, method: 'ping' }]), server, H)).status, 400);
  assert.equal((await handleMcp(post('{nope'), server, H)).status, 400);
  assert.equal((await handleMcp(post('{}', 'text/plain'), server, H)).status, 415);
  const j = await (await handleMcp(post({ jsonrpc: '2.0', id: 3, method: 'resources/list' }), server, H)).json();
  assert.equal(j.error.code, -32601);
});

test('MCP: a tool that is not on this address is refused', async () => {
  const j = await (await handleMcp(post({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'delete', arguments: {} } }), server, H)).json();
  assert.equal(j.error.code, -32602);
});

test('MCP: requests over 100 KB are refused', async () => {
  const big = JSON.stringify({ jsonrpc: '2.0', id: 5, method: 'ping', params: { x: 'a'.repeat(120_000) } });
  assert.equal((await handleMcp(post(big), server, H)).status, 413);
});

// ---------- the tool list
test('tools: exactly six, and the read address gets only describe and query', () => {
  assert.deepEqual(ALL_TOOLS, ['describe', 'query', 'add', 'edit', 'delete', 'undo']);
  assert.deepEqual(READ_TOOLS, ['describe', 'query']);
  for (const n of READ_TOOLS) assert.equal(TOOLS[n].def.annotations.readOnlyHint, true);
  for (const n of ['edit', 'delete', 'undo']) assert.equal(TOOLS[n].def.annotations.destructiveHint, true);
  for (const n of ALL_TOOLS) assert.equal(TOOLS[n].def.inputSchema.additionalProperties, false);
});

// ---------- calling the database (fake fetch)
const env = {
  SUPABASE_URL: 'https://ref.supabase.co', SUPABASE_PUBLISHABLE_KEY: 'pk',
  READER_EMAIL: 'reader@example.com', READER_PASSWORD: 'r', WRITER_EMAIL: 'writer@example.com', WRITER_PASSWORD: 'w',
};
let calls;
function fakeFetch(answer) {
  calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).includes('/auth/v1/token')) return Response.json({ access_token: `tok-${JSON.parse(init.body).email}`, expires_in: 3600 });
    if (String(url).endsWith('/rpc/ai_log')) return new Response(null, { status: 204 });
    return answer(String(url), init);
  };
}
beforeEach(() => _resetTokenCache());

test('tools: read tools use the reader token, write tools the writer token, and both are logged', async () => {
  fakeFetch(() => Response.json([{ id: 1 }]));
  await callTool(env, { name: 'query', args: { table: 'sample_items' }, actor: '42', allowed: ALL_TOOLS });
  await callTool(env, { name: 'add', args: { table: 'sample_items', values: { title: 'x' } }, actor: '42', allowed: ALL_TOOLS });
  const rpcs = calls.filter((c) => c.url.includes('/rpc/')).map((c) => `${c.url.split('/rpc/')[1]}:${c.init.headers.authorization}`);
  assert.deepEqual(rpcs, [
    'ai_query:Bearer tok-reader@example.com', 'ai_log:Bearer tok-reader@example.com',
    'ai_add:Bearer tok-writer@example.com', 'ai_log:Bearer tok-writer@example.com',
  ]);
  const q = JSON.parse(calls.find((c) => c.url.endsWith('/rpc/ai_query')).init.body);
  assert.deepEqual(q, { p_table: 'sample_items', p_filters: {}, p_order_by: null, p_limit: 50 });
});

test('tools: a refusal from the database comes back as a tool error, and is logged as not ok', async () => {
  fakeFetch(() => Response.json({ code: '42501', message: 'unknown table "service_accounts"' }, { status: 403 }));
  const r = await callTool(env, { name: 'query', args: { table: 'service_accounts' }, actor: '42', allowed: ALL_TOOLS });
  assert.equal(r.isError, true);
  assert.match(r.content[0].text, /unknown table/);
  const log = JSON.parse(calls.find((c) => c.url.endsWith('/rpc/ai_log')).init.body);
  assert.equal(log.p_ok, false);
  assert.equal(log.p_tool, 'query');
  assert.equal(log.p_actor, '42');
});

test('tools: a write tool is refused on the read-only address before anything is called', async () => {
  fakeFetch(() => { throw new Error('must not be called'); });
  const r = await callTool(env, { name: 'delete', args: { table: 'sample_items', id: 1 }, actor: '42', allowed: READ_TOOLS });
  assert.equal(r.isError, true);
  assert.equal(calls.length, 0);
});

test('tools: if the call log fails, the tool answer still arrives', async () => {
  calls = [];
  globalThis.fetch = async (url, init) => {
    if (String(url).includes('/auth/v1/token')) return Response.json({ access_token: 't', expires_in: 3600 });
    if (String(url).endsWith('/rpc/ai_log')) throw new Error('log down');
    return Response.json([]);
  };
  const r = await callTool(env, { name: 'describe', args: {}, actor: '42', allowed: ALL_TOOLS });
  assert.equal(r.isError, undefined);
});

test('tools: the database being unreachable is a clear tool error, with no details', async () => {
  globalThis.fetch = async () => { throw new Error('network down: secret detail'); };
  const r = await callTool(env, { name: 'describe', args: {}, actor: '42', allowed: ALL_TOOLS });
  assert.equal(r.isError, true);
  assert.doesNotMatch(r.content[0].text, /secret detail/);
});

// ---------- GitHub sign-in
test('GitHub: only the one allowed numeric id gets in', () => {
  const e = { ALLOWED_GITHUB_ID: '4242' };
  assert.equal(isAllowedUser(e, '4242'), true);
  assert.equal(isAllowedUser(e, 4242), true);
  for (const id of ['42420', '424', '', 'undefined', ' 4242']) assert.equal(isAllowedUser(e, id), false);
  assert.equal(isAllowedUser({ ALLOWED_GITHUB_ID: '' }, ''), false);       // unset: nobody gets in
  assert.equal(isAllowedUser({ ALLOWED_GITHUB_ID: 'abc' }, 'abc'), false); // not a number: nobody gets in
});

test('GitHub: the sign-in link uses PKCE S256 and asks for no permissions', async () => {
  const v = newVerifier();
  assert.equal(v.length, 43);
  const url = new URL(githubAuthorizeUrl({ GITHUB_CLIENT_ID: 'cid' }, { state: 's', challenge: await challengeFor(v), callbackUrl: 'https://tools.example/callback' }));
  assert.equal(url.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(url.searchParams.get('scope'), null);
  assert.equal(url.searchParams.get('allow_signup'), 'false');
});

// ---------- consent page
test('consent page: everything from the client is escaped', () => {
  const html = consentPage({ clientName: '<script>x</script>', redirectHost: 'claude.ai"><b>', redirectIsLoopback: false }, 'h"1', 'full');
  assert.doesNotMatch(html, /<script>x/);
  assert.match(html, /&#60;script&#62;/);
  assert.match(html, /value="h&#34;1"/);
  assert.equal(escape(`&<>"'`), '&#38;&#60;&#62;&#34;&#39;');
});

// ---------- security headers (outside scan, Phase 6)
import { createHash } from 'node:crypto';
import { STYLE, PAGE_HEADERS } from '../src/pages.js';
import { harden } from '../src/index.js';

test('consent page: its one inline style is allowed by exact hash, never unsafe-inline', () => {
  const csp = PAGE_HEADERS['content-security-policy'];
  assert.doesNotMatch(csp, /unsafe-inline/);
  const hash = createHash('sha256').update(STYLE, 'utf8').digest('base64');
  assert.ok(csp.includes(`style-src 'sha256-${hash}'`), 'STYLE changed: put its new sha256 in pages.js');
});

test('pages: browser features off, no embedding by other sites, HTTPS only', () => {
  assert.match(PAGE_HEADERS['strict-transport-security'], /^max-age=15552000; includeSubDomains$/);
  assert.equal(PAGE_HEADERS['permissions-policy'], 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  assert.equal(PAGE_HEADERS['cross-origin-resource-policy'], 'same-origin');
});

test('every response gets the security headers, without replacing ones already set', async () => {
  const r = harden(Response.redirect('https://example.com/next', 302));
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), 'https://example.com/next');
  for (const h of ['content-security-policy', 'x-content-type-options', 'referrer-policy', 'cache-control', 'permissions-policy', 'cross-origin-resource-policy', 'strict-transport-security']) {
    assert.ok(r.headers.get(h), `missing ${h}`);
  }
  const page = harden(new Response('x', { headers: { 'content-security-policy': "default-src 'self'" } }));
  assert.equal(page.headers.get('content-security-policy'), "default-src 'self'");
});
