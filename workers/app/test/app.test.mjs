// Offline tests for the App Worker (customer pages). Run: npm run test:app
import { test } from 'node:test';
import assert from 'node:assert/strict';
import worker, { csp } from '../src/index.js';

const env = {
  API_ORIGIN: 'https://api.example.com', TURNSTILE_SITE_KEY: '0x4AAAAAAATEST', SUPPORT_EMAIL: 'help@example.com',
  // Behaves like Cloudflare's file host: "/" serves index.html, and "/index.html" redirects to "/".
  ASSETS: { fetch: async (req) => {
    const path = new URL(req.url).pathname;
    if (path === '/index.html') return new Response(null, { status: 307, headers: { location: '/' } });
    return new Response(`file:${path === '/' ? '/index.html' : path}`, { headers: { 'content-type': 'text/html' } });
  } },
};
const get = (path, method = 'GET') => worker.fetch(new Request(`https://app.example.com${path}`, { method }), env);

test('every page path serves the one page file, never cached', async () => {
  for (const p of ['/', '/signin', '/signup', '/forgot', '/account', '/auth/confirm', '/pay', '/pay/done']) {
    const r = await get(p);
    assert.equal(r.status, 200, `${p} must not redirect (a redirect here loops forever)`);
    assert.equal(await r.text(), 'file:/index.html', p);
    assert.equal(r.headers.get('cache-control'), 'no-store');
  }
  assert.equal(await (await get('/app.js')).text(), 'file:/app.js');
});

test('strict headers: own scripts + Turnstile only, talk only to itself and the API, no framing, no referrer', async () => {
  const r = await get('/auth/confirm?token_hash=abc&type=recovery');
  const c = r.headers.get('content-security-policy');
  assert.equal(c, csp(env));
  assert.match(c, /script-src 'self' https:\/\/challenges\.cloudflare\.com;/);
  assert.match(c, /connect-src 'self' https:\/\/api\.example\.com;/);
  assert.match(c, /frame-ancestors 'none'/);
  assert.doesNotMatch(c, /unsafe-inline|unsafe-eval|\*/);
  assert.equal(r.headers.get('referrer-policy'), 'no-referrer');          // the reset token never leaks
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.match(r.headers.get('strict-transport-security'), /max-age=\d+/);
});

test('/config.json gives the page only public values', async () => {
  const j = await (await get('/config.json')).json();
  assert.deepEqual(j, { api: 'https://api.example.com', turnstile: '0x4AAAAAAATEST', support: 'help@example.com', payments: false });
});

test('only GET and HEAD', async () => {
  assert.equal((await get('/', 'POST')).status, 405);
  assert.equal((await get('/signin', 'DELETE')).status, 405);
});

test('Phase 8: config.json says payments are off unless the deploy turned them on', async () => {
  assert.equal((await (await get('/config.json')).json()).payments, false);
  const on = await worker.fetch(new Request('https://app.example.com/config.json'), { ...env, PAYMENTS: 'true' });
  assert.equal((await on.json()).payments, true);
  // the page may still only talk to itself and the API: Stripe is reached by leaving the page, never by fetch
  assert.doesNotMatch(csp(env), /stripe/);
});
