// API Worker tests. Run with: npm run test:worker  (Node's built-in test runner, nothing to install)
// Every outside service (Turnstile, Supabase sign-in, the Data API) is replaced by a fake,
// so the tests run offline and never touch a real database.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { _resetTokenCache } from '../src/index.js';

const ORIGIN = 'https://example.com';
const realFetch = globalThis.fetch;
let calls, turnstileSuccess, rpcStatus, logs, realLog;

function env(over = {}) {
  return {
    ALLOWED_ORIGINS: ORIGIN, SUPABASE_URL: 'https://db.example.test',
    TURNSTILE_SECRET: 'test-secret', SUPABASE_PUBLISHABLE_KEY: 'test-key',
    SERVICE_EMAIL: 'service@example.com', SERVICE_PASSWORD: 'test-password',
    FORM_LIMITER: { limit: async () => ({ success: true }) },
    ...over,
  };
}
const good = { name: 'Test Person', email: 'person@example.com', message: 'Hello', turnstileToken: 'x'.repeat(20) };
const post = (body, headers = {}) => new Request('https://api.example.com/forms/sample', {
  method: 'POST',
  headers: { origin: ORIGIN, 'content-type': 'application/json', 'cf-connecting-ip': '203.0.113.5', ...headers },
  body: typeof body === 'string' ? body : JSON.stringify(body),
});

beforeEach(() => {
  calls = []; turnstileSuccess = true; rpcStatus = 204; logs = [];
  _resetTokenCache();
  globalThis.fetch = async (url) => {
    const u = String(url); calls.push(u);
    if (u.includes('siteverify')) return Response.json({ success: turnstileSuccess, hostname: 'example.com' });
    if (u.includes('/auth/v1/token')) return Response.json({ access_token: 'token', expires_in: 3600 });
    if (u.includes('/rpc/submit_sample_form')) return new Response(null, { status: rpcStatus });
    return new Response('unexpected', { status: 500 });
  };
  realLog = console.log; console.log = (line) => logs.push(String(line));
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });

test('GET /health answers ok', async () => {
  const r = await worker.fetch(new Request('https://api.example.com/health'), env());
  assert.equal(r.status, 200);
  assert.equal(await r.text(), 'ok');
});

test('unknown paths are 404', async () => {
  const r = await worker.fetch(new Request('https://api.example.com/admin'), env());
  assert.equal(r.status, 404);
});

test('a valid form from our own site is saved (201) with the CORS approval header', async () => {
  const r = await worker.fetch(post(good), env());
  assert.equal(r.status, 201);
  assert.equal(r.headers.get('access-control-allow-origin'), ORIGIN);
  assert.ok(calls.some((u) => u.includes('/rpc/submit_sample_form')));
});

test('a form from another site is refused (403) and gets no CORS approval', async () => {
  const r = await worker.fetch(post(good, { origin: 'https://evil.example' }), env());
  assert.equal(r.status, 403);
  assert.equal(r.headers.get('access-control-allow-origin'), null);
  assert.equal(calls.length, 0);
});

test('a request with no Origin (not a browser on our site) is refused', async () => {
  const req = new Request('https://api.example.com/forms/sample', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(good) });
  const r = await worker.fetch(req, env());
  assert.equal(r.status, 403);
});

test('the CORS preflight is answered only for our own site', async () => {
  const ok = await worker.fetch(new Request('https://api.example.com/forms/sample', { method: 'OPTIONS', headers: { origin: ORIGIN } }), env());
  assert.equal(ok.status, 204);
  assert.equal(ok.headers.get('access-control-allow-methods'), 'POST');
  const bad = await worker.fetch(new Request('https://api.example.com/forms/sample', { method: 'OPTIONS', headers: { origin: 'https://evil.example' } }), env());
  assert.equal(bad.status, 403);
});

test('other methods on the form are 405', async () => {
  const r = await worker.fetch(new Request('https://api.example.com/forms/sample', { headers: { origin: ORIGIN } }), env());
  assert.equal(r.status, 405);
});

test('over the rate limit: 429, and nothing else is called', async () => {
  const r = await worker.fetch(post(good), env({ FORM_LIMITER: { limit: async () => ({ success: false }) } }));
  assert.equal(r.status, 429);
  assert.equal(calls.length, 0);
});

test('a failed Turnstile check is refused (403) and the database is never called', async () => {
  turnstileSuccess = false;
  const r = await worker.fetch(post(good), env());
  assert.equal(r.status, 403);
  assert.ok(!calls.some((u) => u.includes('/rpc/')));
});

test('a missing Turnstile token is refused without calling anyone', async () => {
  const { turnstileToken, ...noToken } = good;
  const r = await worker.fetch(post(noToken), env());
  assert.equal(r.status, 403);
  assert.equal(calls.length, 0);
});

test('bad fields are refused (400) before Turnstile or the database', async () => {
  const r = await worker.fetch(post({ ...good, email: 'not-an-email' }), env());
  assert.equal(r.status, 400);
  assert.equal(calls.length, 0);
});

test('a body over 10 KB is refused (413)', async () => {
  const r = await worker.fetch(post({ ...good, message: 'x'.repeat(11_000) }), env());
  assert.equal(r.status, 413);
});

test('only JSON is accepted (415)', async () => {
  const r = await worker.fetch(post('name=x', { 'content-type': 'application/x-www-form-urlencoded' }), env());
  assert.equal(r.status, 415);
});

test('if the database refuses the input, the visitor gets 400', async () => {
  rpcStatus = 400;
  const r = await worker.fetch(post(good), env());
  assert.equal(r.status, 400);
});

test('logs never contain names, emails or messages (C4)', async () => {
  await worker.fetch(post(good), env());
  const all = logs.join('\n');
  assert.ok(logs.length > 0);
  for (const secret of [good.name, good.email, good.message, 'test-password', 'token']) {
    assert.ok(!all.includes(secret), `log contains: ${secret}`);
  }
});

test('every response carries the security headers', async () => {
  const r = await worker.fetch(new Request('https://api.example.com/health'), env());
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('cache-control'), 'no-store');
});
