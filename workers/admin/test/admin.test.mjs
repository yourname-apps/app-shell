// Offline tests for the admin kit Worker (no network, no database, nothing to install).
// Fake Cloudflare Access (real RSA-signed tokens), fake Data API, fake page files.
// Run: npm run test:admin
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { PAGE_CSP } from '../src/index.js';
import { _resetKeyCache } from '../src/access.js';
import { _resetTokenCache } from '../src/db.js';

const TEAM = 'https://team-test.cloudflareaccess.com';
const AUD = 'a'.repeat(64);
const SITE = 'https://admin.example.com';
const SB = 'https://ref.supabase.co';

const b64url = (buf) => Buffer.from(buf).toString('base64url');
async function keyPair() {
  const k = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  return { ...k, jwk: { ...(await crypto.subtle.exportKey('jwk', k.publicKey)), kid: 'k1' } };
}
const good = await keyPair();
const evil = await keyPair();

async function token(claims = {}, { key = good, header = {} } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const h = b64url(JSON.stringify({ alg: 'RS256', kid: 'k1', ...header }));
  const p = b64url(JSON.stringify({ iss: TEAM, aud: [AUD], email: 'Owner@Example.com', iat: now, nbf: now, exp: now + 3600, type: 'app', ...claims }));
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key.privateKey, new TextEncoder().encode(`${h}.${p}`));
  return `${h}.${p}.${b64url(sig)}`;
}

// ---- fakes
let rpcCalls, assetCalls, limiterOk, testOk, jobs, dbReply, logs;
const realFetch = globalThis.fetch;
const realLog = console.log;
function env(over = {}) {
  return {
    PUBLIC_URL: SITE, ACCESS_TEAM: TEAM, ACCESS_AUD: AUD, SUPABASE_URL: SB,
    SUPABASE_PUBLISHABLE_KEY: 'pk', ADMIN_EMAIL: 'admin-kit@example.com', ADMIN_PASSWORD: 'pw',
    ADMIN_LIMITER: { limit: async () => ({ success: limiterOk }) },
    TEST_LIMITER: { limit: async () => ({ success: testOk }) },
    JOBS: { send: async (b) => { jobs.push(b); } },
    ASSETS: { fetch: async (req) => { assetCalls.push(new URL(req.url).pathname); return new Response('<!doctype html>page', { headers: { 'content-type': 'text/html' } }); } },
    ...over,
  };
}
beforeEach(() => {
  rpcCalls = []; assetCalls = []; limiterOk = true; testOk = true; jobs = []; logs = [];
  dbReply = () => new Response(JSON.stringify({ me: { id: 'x', name: 'Olivia', owner: true }, staff: [], roles: [], ai_tables: [] }), { status: 200 });
  _resetKeyCache(); _resetTokenCache();
  console.log = (line) => logs.push(String(line));
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `${TEAM}/cdn-cgi/access/certs`) return new Response(JSON.stringify({ keys: [good.jwk] }));
    if (url === `${SB}/auth/v1/token?grant_type=password`) {
      const b = JSON.parse(init.body);
      assert.equal(b.email, 'admin-kit@example.com');
      return new Response(JSON.stringify({ access_token: 'admin-token', expires_in: 3600 }));
    }
    if (url.startsWith(`${SB}/rest/v1/rpc/`)) {
      assert.equal(init.headers.authorization, 'Bearer admin-token');
      rpcCalls.push({ fn: url.split('/').pop(), body: JSON.parse(init.body) });
      return dbReply();
    }
    throw new Error(`unexpected fetch ${url}`);
  };
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });

const req = async (path, { method = 'GET', jwt, headers = {}, body } = {}) => {
  const h = { ...headers };
  if (jwt !== null) h['cf-access-jwt-assertion'] = jwt ?? await token();
  return new Request(`${SITE}${path}`, { method, headers: h, body });
};
const post = (path, body, headers = {}) => req(path, {
  method: 'POST', body: typeof body === 'string' ? body : JSON.stringify(body),
  headers: { origin: SITE, 'sec-fetch-site': 'same-origin', 'content-type': 'application/json', ...headers },
});
const run = async (r, e = env()) => worker.fetch(await r, e, { waitUntil() {} });

// ---------- 1. Access: nobody gets anything without a valid token for THIS app
test('no Access token: 401 and no file is served', async () => {
  const r = await run(req('/', { jwt: null }));
  assert.equal(r.status, 401);
  assert.deepEqual(assetCalls, []);
  assert.deepEqual(rpcCalls, []);
});

test('forged, unsigned, wrong-audience, wrong-issuer, expired or email-less tokens are refused', async () => {
  const now = Math.floor(Date.now() / 1000);
  const bad = [
    await token({}, { key: evil }),                                  // signed by someone else
    (await token()).split('.').slice(0, 2).join('.') + '.',          // signature removed
    await token({}, { header: { alg: 'none' } }),                    // "none" algorithm
    await token({}, { header: { alg: 'HS256' } }),                   // shared-secret algorithm
    await token({ aud: ['b'.repeat(64)] }),                          // a token for ANOTHER Access app
    await token({ iss: 'https://other.cloudflareaccess.com' }),      // another team
    await token({ exp: now - 10 }),                                  // expired
    await token({ nbf: now + 3600 }),                                // not valid yet
    await token({ email: undefined }),                               // no email
    'not-a-token',
  ];
  for (const jwt of bad) {
    const r = await run(req('/api/overview', { jwt }));
    assert.equal(r.status, 401, `refused: ${jwt.slice(0, 30)}`);
  }
  assert.deepEqual(rpcCalls, []);
  assert.deepEqual(assetCalls, []);
});

test('missing or malformed settings fail closed (401)', async () => {
  for (const over of [{ ACCESS_AUD: '' }, { ACCESS_TEAM: 'https://evil.example.com' }, { ACCESS_AUD: 'short' }]) {
    const r = await run(req('/'), env(over));
    assert.equal(r.status, 401);
  }
  assert.deepEqual(assetCalls, []);
});

test('a new signing key is fetched once when Access rotates keys', async () => {
  let certCalls = 0;
  const inner = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    if (String(input) === `${TEAM}/cdn-cgi/access/certs`) {
      certCalls++;
      return new Response(JSON.stringify({ keys: certCalls === 1 ? [] : [good.jwk] }));
    }
    return inner(input, init);
  };
  const r = await run(req('/'));
  assert.equal(r.status, 200);
  assert.equal(certCalls, 2);
});

// ---------- 2. The page: only after the check, with strict headers
test('signed in: the page is served with strict security headers', async () => {
  const r = await run(req('/'));
  assert.equal(r.status, 200);
  assert.deepEqual(assetCalls, ['/']);
  assert.equal(r.headers.get('content-security-policy'), PAGE_CSP);
  assert.match(PAGE_CSP, /script-src 'self';/);
  assert.doesNotMatch(PAGE_CSP, /unsafe-inline|unsafe-eval|\*/);
  assert.match(PAGE_CSP, /frame-ancestors 'none'/);
  assert.match(PAGE_CSP, /require-trusted-types-for 'script'/);
  for (const [k, v] of [['x-frame-options', 'DENY'], ['x-content-type-options', 'nosniff'], ['cache-control', 'no-store'],
    ['referrer-policy', 'no-referrer'], ['cross-origin-opener-policy', 'same-origin']]) assert.equal(r.headers.get(k), v);
  assert.match(r.headers.get('strict-transport-security'), /max-age=\d+/);
});

test('only GET and HEAD for the page', async () => {
  const r = await run(req('/', { method: 'POST', body: 'x' }));
  assert.equal(r.status, 405);
  assert.deepEqual(assetCalls, []);
});

// ---------- 3. Reads
test('overview: calls admin_overview with the verified email, lower-case', async () => {
  const r = await run(req('/api/overview'));
  assert.equal(r.status, 200);
  assert.deepEqual(rpcCalls, [{ fn: 'admin_overview', body: { p_actor: 'owner@example.com' } }]);
  assert.equal(r.headers.get('content-type'), 'application/json');
});

test('activity: the limit is kept between 1 and 200', async () => {
  for (const [q, want] of [['', 50], ['?limit=5', 5], ['?limit=0', 1], ['?limit=9999', 200], ['?limit=abc', 50], ['?limit=2.5', 50]]) {
    rpcCalls = [];
    await run(req(`/api/activity${q}`));
    assert.deepEqual(rpcCalls[0], { fn: 'admin_activity', body: { p_actor: 'owner@example.com', p_limit: want } }, q);
  }
});

// ---------- 4. Writes: only from our own page, only valid input
test('writes from another site, a form, or without Origin are refused before the database', async () => {
  const body = { role: 'coach', table: 'sample_items', read: true, add: false, edit: false, delete: false };
  for (const h of [
    { origin: 'https://evil.example.com' },
    { origin: '' },
    { 'sec-fetch-site': 'cross-site' },
    { 'sec-fetch-site': 'same-site' },
    { 'content-type': 'application/x-www-form-urlencoded' },
    { 'content-type': 'text/plain' },
  ]) {
    const r = await run(post('/api/grant', body, h));
    assert.equal(r.status, 403, JSON.stringify(h));
  }
  assert.deepEqual(rpcCalls, []);
});

test('bad input is refused before the database', async () => {
  const id = '0dddc917-0000-4000-8000-000000000000';
  const cases = [
    ['/api/staff/add', { email: 'not-an-email', name: 'X' }],
    ['/api/staff/add', { email: 'a@b.co', name: '' }],
    ['/api/staff/add', { email: 'a@b.co', name: 'x'.repeat(101) }],
    ['/api/staff/update', { staff: 'not-a-uuid', active: false }],
    ['/api/staff/update', { staff: id }],                               // nothing to change
    ['/api/staff/update', { staff: id, active: 'false' }],              // a string, not a boolean
    ['/api/staff/role', { staff: id, role: 'Owner', on: true }],        // capital letters
    ['/api/staff/role', { staff: id, role: "x'; drop table", on: true }],
    ['/api/role/save', { role: 'coach', label_en: 'Coach' }],           // Spanish name missing
    ['/api/role/delete', { role: '' }],
    ['/api/grant', { role: 'coach', table: 'sample_items', read: 1, add: 0, edit: 0, delete: 0 }],
    ['/api/grant', { role: 'coach', table: 'Sample-Items', read: true, add: false, edit: false, delete: false }],
    ['/api/grant', ['coach']],
  ];
  for (const [path, body] of cases) {
    const r = await run(post(path, body));
    assert.equal(r.status, 400, `${path} ${JSON.stringify(body)}`);
  }
  assert.equal((await run(post('/api/grant', '{not json'))).status, 400);
  assert.equal((await run(post('/api/staff/add', JSON.stringify({ email: 'a@b.co', name: 'x'.repeat(5000) })))).status, 413);
  assert.equal((await run(post('/api/nothing', {}))).status, 404);
  assert.equal((await run(req('/api/grant', { method: 'PUT', body: '{}' }))).status, 405);
  assert.deepEqual(rpcCalls, []);
});

test('each write calls its one database function with the verified email', async () => {
  const id = '0dddc917-0000-4000-8000-000000000000';
  dbReply = () => new Response('null', { status: 200 });
  const cases = [
    ['/api/staff/add', { email: ' New@Example.com ', name: ' Nia ' }, 'admin_staff_add', { p_email: 'new@example.com', p_name: 'Nia' }],
    ['/api/staff/update', { staff: id, active: false }, 'admin_staff_update', { p_staff: id, p_name: null, p_active: false }],
    ['/api/staff/role', { staff: id, role: 'coach', on: true }, 'admin_staff_role', { p_staff: id, p_role: 'coach', p_on: true }],
    ['/api/role/save', { role: 'front_desk', label_en: 'Front desk', label_es: 'Recepción' }, 'admin_role_save', { p_role: 'front_desk', p_label_en: 'Front desk', p_label_es: 'Recepción' }],
    ['/api/role/delete', { role: 'front_desk' }, 'admin_role_delete', { p_role: 'front_desk' }],
    ['/api/grant', { role: 'coach', table: 'sample_items', read: true, add: true, edit: false, delete: false }, 'admin_grant',
      { p_role: 'coach', p_table: 'sample_items', p_read: true, p_add: true, p_edit: false, p_delete: false }],
  ];
  for (const [path, body, fn, params] of cases) {
    rpcCalls = [];
    const r = await run(post(path, body));
    assert.equal(r.status, 200, path);
    assert.deepEqual(rpcCalls, [{ fn, body: { p_actor: 'owner@example.com', ...params } }], path);
  }
});

test('the extra field p_actor in a request body cannot change who is acting', async () => {
  dbReply = () => new Response('null', { status: 200 });
  await run(post('/api/role/delete', { role: 'coach', p_actor: 'someone@else.com', actor: 'x' }));
  assert.equal(rpcCalls[0].body.p_actor, 'owner@example.com');
});

// ---------- 5. Database answers
test('database refusals come back with their own message; anything else is generic', async () => {
  dbReply = () => new Response(JSON.stringify({ code: '42501', message: 'only an owner may give or take the admin role' }), { status: 403 });
  let r = await run(post('/api/role/delete', { role: 'coach' }));
  assert.equal(r.status, 403);
  assert.deepEqual(await r.json(), { error: 'only an owner may give or take the admin role' });

  dbReply = () => new Response(JSON.stringify({ code: '23505', message: 'duplicate key value violates unique constraint "staff_email_key" Key (email)=(a@b.co)' }), { status: 409 });
  r = await run(post('/api/staff/add', { email: 'a@b.co', name: 'A' }));
  assert.equal(r.status, 409);
  assert.deepEqual(await r.json(), { error: 'that already exists' });   // the email is not echoed

  dbReply = () => new Response(JSON.stringify({ code: 'XX000', message: 'internal detail: relation app_private.staff ...' }), { status: 500 });
  r = await run(req('/api/overview'));
  assert.equal(r.status, 502);
  assert.deepEqual(await r.json(), { error: 'the database could not do this' });
});

test('the database being unreachable gives a plain 500', async () => {
  const inner = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    if (String(input).startsWith(SB)) throw new TypeError('network down');
    return inner(input, init);
  };
  const r = await run(req('/api/overview'));
  assert.equal(r.status, 500);
  assert.match((await r.json()).error, /try again/);
});

// ---------- 6. Limits and logs
test('rate limit: 429 with retry-after, nothing else runs', async () => {
  limiterOk = false;
  const r = await run(req('/api/overview'));
  assert.equal(r.status, 429);
  assert.equal(r.headers.get('retry-after'), '60');
  assert.deepEqual(rpcCalls, []);
});

test('logs hold no email, token or data', async () => {
  await run(req('/api/overview'));
  await run(post('/api/staff/add', { email: 'secret.person@example.com', name: 'Secret' }));
  await run(req('/', { jwt: 'junk' }));
  const all = logs.join('\n');
  assert.ok(logs.length >= 3);
  assert.doesNotMatch(all, /@|Secret|eyJ|admin-token/);
  for (const line of logs) assert.deepEqual(Object.keys(JSON.parse(line)).sort(), ['path', 'reason', 'rid', 'status']);
});

test('API answers carry the API headers and no framing', async () => {
  const r = await run(req('/api/overview'));
  assert.equal(r.headers.get('content-security-policy'), "default-src 'none'; frame-ancestors 'none'");
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.ok(r.headers.get('x-request-id'));
});

// ---------- 7. Step 5 test buttons (S4, S5 proofs)
test('test email: queued only to the signed-in person, after the database says owner or admin', async () => {
  const r = await run(post('/api/test/email', { lang: 'es', to: 'someone-else@example.com' }));
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.queued, true);
  assert.deepEqual(rpcCalls, [{ fn: 'admin_overview', body: { p_actor: 'owner@example.com' } }]);
  assert.equal(jobs.length, 1);
  assert.deepEqual({ ...jobs[0], id: 'x' }, { id: 'x', type: 'email', to: 'owner@example.com', template: 'test', lang: 'es', data: { name: 'Olivia' } });
  assert.equal(jobs[0].id, j.job);
});

test('test failing job: queues one test_fail job with nothing else in it', async () => {
  const r = await run(post('/api/test/fail', {}));
  assert.equal(r.status, 200);
  assert.deepEqual(Object.keys(jobs[0]).sort(), ['id', 'type']);
  assert.equal(jobs[0].type, 'test_fail');
});

test('test buttons: refused for non-admins, other sites, bad input and over 3 a minute', async () => {
  dbReply = () => new Response(JSON.stringify({ code: '42501', message: 'only an active owner or admin can use the admin kit' }), { status: 403 });
  assert.equal((await run(post('/api/test/email', {}))).status, 403);
  dbReply = () => new Response(JSON.stringify({ me: { id: 'x', name: 'O', owner: true } }), { status: 200 });
  assert.equal((await run(post('/api/test/email', {}, { origin: 'https://evil.example.com' }))).status, 403);
  assert.equal((await run(post('/api/test/email', { lang: 'fr' }))).status, 400);
  assert.equal((await run(req('/api/test/fail'))).status, 404);          // GET is not a way in
  testOk = false;
  assert.equal((await run(post('/api/test/fail', {}))).status, 429);
  assert.deepEqual(jobs, []);
});

test('test buttons: logs hold no email', async () => {
  await run(post('/api/test/email', {}));
  assert.doesNotMatch(logs.join('\n'), /@/);
});

// ---------- Step 7: delete requests
test('delete requests: list; restore and delete go to the database with the signed-in admin, and tell the customer', async () => {
  const e = env({ APP_ORIGIN: 'https://app.example.com' });
  dbReply = () => new Response(JSON.stringify({ requests: [], archive: [] }), { status: 200 });
  assert.equal((await run(req('/api/deletes'), e)).status, 200);
  assert.deepEqual(rpcCalls.at(-1), { fn: 'admin_delete_requests', body: { p_actor: 'owner@example.com' } });
  dbReply = () => new Response(JSON.stringify({ name: 'Ana', email: 'ana@example.com', lang: 'es' }), { status: 200 });
  const r = await run(post('/api/deletes/restore', { id: 7 }), e);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { ok: true }, 'the customer\'s details stay out of the answer');
  assert.deepEqual(rpcCalls.at(-1), { fn: 'admin_delete_restore', body: { p_actor: 'owner@example.com', p_id: 7 } });
  assert.equal(jobs.at(-1).template, 'account_restored');
  assert.equal(jobs.at(-1).to, 'ana@example.com');
  assert.equal(jobs.at(-1).data.link, 'https://app.example.com/signin');
  await run(post('/api/deletes/delete', { id: 7 }), e);
  assert.equal(jobs.at(-1).template, 'account_deleted');
  assert.ok(logs.every((l) => !/ana@example|Ana/.test(l)), 'logs hold no customer details');
});

test('delete requests: bad ids, other sites and database refusals send nothing', async () => {
  const e = env({ APP_ORIGIN: 'https://app.example.com' });
  for (const id of ['7', -1, 0, 1.5, null]) assert.equal((await run(post('/api/deletes/delete', { id }), e)).status, 400);
  assert.equal((await run(post('/api/deletes/delete', { id: 7 }, { origin: 'https://evil.example.com' }), e)).status, 403);
  dbReply = () => new Response(JSON.stringify({ code: '22023', message: 'the 3-day restore window is still open' }), { status: 400 });
  assert.equal((await run(post('/api/deletes/delete', { id: 7 }), e)).status, 400);
  assert.equal(jobs.length, 0);
});

// ---------- Phase 8: payments (only when the app turns them on)
const PRICE = { key: 'sample_plan', name: 'Sample plan', stripe_price: 'price_TESTplan0001', mode: 'subscription', interval: 'month',
  amount_cents: 500, currency: 'usd', grants: 'sample_plan', active: true };

test('payments off (default): the Payments routes answer 404 and the database is never called', async () => {
  assert.equal((await run(req('/api/payments'))).status, 404);
  assert.equal((await run(post('/api/prices/save', PRICE))).status, 404);
  assert.equal(rpcCalls.length, 0);
});

test('payments on: read with the signed-in admin; saving a price calls admin_price_save', async () => {
  const e = env({ PAYMENTS: 'true' });
  dbReply = () => new Response(JSON.stringify({ enabled: true, prices: [], recent: [], totals_30d: [], active_subscriptions: 0, events: [] }), { status: 200 });
  assert.equal((await run(req('/api/payments'), e)).status, 200);
  assert.deepEqual(rpcCalls.at(-1), { fn: 'admin_payments', body: { p_actor: 'owner@example.com' } });
  dbReply = () => new Response(null, { status: 204 });
  assert.equal((await run(post('/api/prices/save', PRICE), e)).status, 200);
  assert.deepEqual(rpcCalls.at(-1), { fn: 'admin_price_save', body: { p_actor: 'owner@example.com', p_key: 'sample_plan', p_name: 'Sample plan',
    p_stripe_price: 'price_TESTplan0001', p_mode: 'subscription', p_amount_cents: 500, p_currency: 'usd', p_interval: 'month',
    p_grants: 'sample_plan', p_active: true } });
});

test('payments on: bad prices and other sites are refused before the database', async () => {
  const e = env({ PAYMENTS: 'true' });
  for (const bad of [{ stripe_price: 'sk_live_oops' }, { amount_cents: 1 }, { amount_cents: 5.5 }, { mode: 'payment', interval: 'month' },
    { interval: null }, { currency: 'USD$' }, { key: 'Bad Key' }, { active: 'yes' }]) {
    assert.equal((await run(post('/api/prices/save', { ...PRICE, ...bad }), e)).status, 400, JSON.stringify(bad));
  }
  assert.equal((await run(post('/api/prices/save', PRICE, { origin: 'https://evil.example' }), e)).status, 403);
  assert.equal(rpcCalls.length, 0);
});
