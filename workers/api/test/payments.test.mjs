// Payments module tests (Phase 8: P1–P5), with the module built in. Offline: fake Supabase (records every
// database call), fake Stripe API, fake Turnstile. The signature tests use real HMAC-SHA256, like Stripe.
// Run with: npm run test:worker
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';

const { default: worker, _resetTokenCache } = await import('../src/index.js');
const { verifyStripe, form } = await import('../src/payments.js');

const APP = 'https://app.example.com';
const SB = 'https://db.example.test';
const WHSEC = 'whsec_test_signing_secret_0123456789';
const REQ = '11111111-2222-4333-8444-555555555555';
const MEMBER = '99999999-8888-4777-8666-555555555555';
const realFetch = globalThis.fetch;
let calls, stripeCalls, logs, realLog, rpcAnswers, stripeAnswer, turnstile;

const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const now = () => Math.floor(Date.now() / 1000);
const access = `h.${b64url({ sub: 'user-1', iat: now(), exp: now() + 3600, role: 'authenticated' })}.sig`;
const SIGNED_IN = `__Host-s=${access}; __Host-r=refresh-1`;

const env = {
  APP_ORIGIN: APP, SUPABASE_URL: SB, SUPABASE_PUBLISHABLE_KEY: 'sb_publishable_test', SERVICE_EMAIL: 'service@example.com',
  SERVICE_PASSWORD: 'x', TURNSTILE_SECRET: 't', STRIPE_KEY: 'fake-restricted-key-for-tests', STRIPE_WEBHOOK_SECRET: WHSEC, STRIPE_LIVE: 'false',
  AUTH_LIMITER: { limit: async () => ({ success: true }) }, SIGNIN_LIMITER: { limit: async () => ({ success: true }) },
  FORM_LIMITER: { limit: async () => ({ success: true }) },
};

beforeEach(() => {
  calls = []; stripeCalls = []; logs = []; turnstile = true;
  rpcAnswers = {
    pay_prices: () => [[{ key: 'sample_plan', name: 'Sample plan', mode: 'subscription', amount_cents: 500, currency: 'usd', interval: 'month' }], 200],
    pay_mine: () => [{ access: [], purchases: [], subscriptions: [], has_billing: false }, 200],
    pay_checkout_start: () => [{ request_id: REQ, stripe_price_id: 'price_FROMDATABASE01', mode: 'payment', customer: null, email: 'ana@example.com' }, 200],
    pay_checkout_attach: () => [null, 204],
    pay_portal_customer: () => ['cus_TESTana0001', 200],
    pay_event: () => ['granted', 200],
  };
  stripeAnswer = (path) => path === '/v1/checkout/sessions'
    ? [{ id: 'cs_test_abc12345', url: 'https://checkout.stripe.com/c/pay/cs_test_abc12345' }, 200]
    : [{ id: 'bps_1', url: 'https://billing.stripe.com/p/session/test_1' }, 200];
  realLog = console.log; console.log = (l) => logs.push(String(l));
  _resetTokenCache();
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(url);
    if (u.hostname === 'challenges.cloudflare.com') return Response.json({ success: turnstile, hostname: 'app.example.com' });
    if (u.hostname === 'api.stripe.com') {
      stripeCalls.push({ path: u.pathname, headers: init.headers, body: new URLSearchParams(init.body) });
      const [j, s] = stripeAnswer(u.pathname); return Response.json(j, { status: s });
    }
    if (u.pathname === '/auth/v1/token') return Response.json({ access_token: 'svc-token', expires_in: 3600 });
    const m = u.pathname.match(/^\/rest\/v1\/rpc\/(\w+)$/);
    if (m) {
      const body = init.body ? JSON.parse(init.body) : {};
      calls.push({ fn: m[1], body, token: (init.headers.authorization || '').replace('Bearer ', '') });
      const [j, s] = (rpcAnswers[m[1]] || (() => [{ code: 'PGRST202' }, 404]))(body);
      return s === 204 ? new Response(null, { status: 204 }) : Response.json(j, { status: s });
    }
    throw new Error(`unexpected fetch ${url}`);
  };
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });

const call = (path, { method = 'POST', body, cookie = SIGNED_IN, origin = APP, headers = {} } = {}) => worker.fetch(
  new Request(`https://api.example.com${path}`, { method, body: body === undefined ? undefined : JSON.stringify(body),
    headers: { origin, cookie, 'content-type': 'application/json', 'sec-fetch-site': 'same-site', 'cf-connecting-ip': '1.2.3.4', ...headers } }),
  env, { waitUntil() {} });

function signed(event, { t = now(), secret = WHSEC } = {}) {
  const raw = JSON.stringify(event);
  const sig = createHmac('sha256', secret).update(`${t}.${raw}`).digest('hex');
  return new Request('https://api.example.com/hooks/stripe', { method: 'POST', body: raw,
    headers: { 'stripe-signature': `t=${t},v1=${sig}`, 'content-type': 'application/json' } });
}
const EVENT = { id: 'evt_test_1', type: 'checkout.session.completed', livemode: false, data: { object: { id: 'cs_test_abc12345' } } };

// ------------------------------------------------------------------ checkout (P1, P3)
test('P3: checkout uses the Stripe price from the database; a price id or amount from the browser is ignored', async () => {
  const r = await call('/auth/pay/checkout', { body: { price: 'sample_product', turnstile: 'tok-1234567890',
    stripe_price: 'price_CHEAPHACK0001', amount_cents: 1, currency: 'jpy' } });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).url, 'https://checkout.stripe.com/c/pay/cs_test_abc12345');
  const start = calls.find((c) => c.fn === 'pay_checkout_start');
  assert.deepEqual(start.body, { p_price_key: 'sample_product', p_member: null, p_adult: null });
  assert.equal(start.token, access, 'the database sees the customer\'s own token, not the service account');
  const sent = stripeCalls[0].body;
  assert.equal(sent.get('line_items[0][price]'), 'price_FROMDATABASE01');
  assert.equal(sent.get('line_items[0][quantity]'), '1');
  assert.equal([...sent.keys()].some((k) => /amount|currency|price_data/.test(k)), false, 'no amount ever goes to Stripe from us');
  assert.equal(sent.get('client_reference_id'), REQ);
  assert.equal(sent.get('metadata[request_id]'), REQ);
  assert.equal(sent.get('customer_email'), 'ana@example.com');
  assert.equal(sent.get('customer_creation'), 'always');
  assert.equal(sent.get('success_url'), `${APP}/pay/done?r=${REQ}`);
  assert.equal(stripeCalls[0].headers['idempotency-key'], `checkout-${REQ}`);
  assert.equal(stripeCalls[0].headers.authorization, 'Bearer fake-restricted-key-for-tests');
  assert.deepEqual(calls.find((c) => c.fn === 'pay_checkout_attach').body, { p_request: REQ, p_session: 'cs_test_abc12345' });
});

test('checkout for a subscription for a managed member: the subscription carries the request id', async () => {
  rpcAnswers.pay_checkout_start = () => [{ request_id: REQ, stripe_price_id: 'price_PLAN000001', mode: 'subscription', customer: 'cus_TESTana0001', email: 'ana@example.com' }, 200];
  const r = await call('/auth/pay/checkout', { body: { price: 'sample_plan', member: MEMBER, turnstile: 'tok-1234567890' } });
  assert.equal(r.status, 200);
  assert.equal(calls.find((c) => c.fn === 'pay_checkout_start').body.p_member, MEMBER);
  const sent = stripeCalls[0].body;
  assert.equal(sent.get('mode'), 'subscription');
  assert.equal(sent.get('subscription_data[metadata][request_id]'), REQ);
  assert.equal(sent.get('customer'), 'cus_TESTana0001');
  assert.equal(sent.get('customer_email'), null, 'an existing Stripe customer is reused');
  assert.equal(sent.get('customer_creation'), null);
});

test('checkout refuses: signed out, no Turnstile, bad fields, another site', async () => {
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' }, cookie: '' })).status, 401);
  turnstile = false;
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' } })).status, 403);
  turnstile = true;
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'Sample Plan!', turnstile: 'tok-1234567890' } })).status, 400);
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'sample_plan', member: 'not-an-id', turnstile: 'tok-1234567890' } })).status, 400);
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' }, origin: 'https://evil.example' })).status, 403);
  assert.equal(stripeCalls.length, 0, 'Stripe was never called');
});

test('checkout passes the database\'s refusals on: not allowed, already subscribed, too many, payments off', async () => {
  for (const [code, status, error] of [['42501', 403, 'not_allowed'], ['23505', 409, 'already_active'], ['54000', 429, 'too_many'], ['55000', 404, 'payments_off'], ['P0002', 404, 'not_found']]) {
    rpcAnswers.pay_checkout_start = () => [{ code }, 400];
    const r = await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' } });
    assert.equal(r.status, status); assert.equal((await r.json()).error, error);
  }
  assert.equal(stripeCalls.length, 0);
});

test('P1: the page is only ever sent to Stripe\'s own Checkout page', async () => {
  stripeAnswer = () => [{ id: 'cs_test_abc12345', url: 'https://evil.example/pay' }, 200];
  const r = await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' } });
  assert.equal(r.status, 502);
  stripeAnswer = () => [{ error: { type: 'invalid_request_error' } }, 400];
  assert.equal((await call('/auth/pay/checkout', { body: { price: 'sample_plan', turnstile: 'tok-1234567890' } })).status, 502);
  assert.equal(calls.some((c) => c.fn === 'pay_checkout_attach'), false);
});

test('portal: my own Stripe customer only, to Stripe\'s hosted portal', async () => {
  const r = await call('/auth/pay/portal', { body: {} });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).url, 'https://billing.stripe.com/p/session/test_1');
  assert.equal(stripeCalls[0].body.get('customer'), 'cus_TESTana0001');
  assert.equal(stripeCalls[0].body.get('return_url'), `${APP}/pay`);
  rpcAnswers.pay_portal_customer = () => [{ code: 'P0002' }, 400];
  assert.equal((await call('/auth/pay/portal', { body: {} })).status, 404);
});

test('prices and "mine" read with the customer\'s own token', async () => {
  const p = await call('/auth/pay/prices', { method: 'GET' });
  assert.equal(p.status, 200);
  assert.equal((await p.json()).items[0].key, 'sample_plan');
  const m = await call('/auth/pay/mine', { method: 'GET' });
  assert.equal(m.status, 200);
  assert.ok(calls.every((c) => c.token === access));
});

// ------------------------------------------------------------------ Stripe's events (P2)
test('P2: a correctly signed, fresh event reaches the database with the service account', async () => {
  const r = await worker.fetch(signed(EVENT), env, {});
  assert.equal(r.status, 200);
  const c = calls.find((x) => x.fn === 'pay_event');
  assert.equal(c.token, 'svc-token');
  assert.deepEqual(c.body.p_event, EVENT);
});

test('P2: unsigned, wrongly signed, old and other-mode events are refused before the database', async () => {
  const raw = JSON.stringify(EVENT);
  const none = new Request('https://api.example.com/hooks/stripe', { method: 'POST', body: raw });
  assert.equal((await worker.fetch(none, env, {})).status, 400);
  assert.equal((await worker.fetch(signed(EVENT, { secret: 'whsec_someone_else' }), env, {})).status, 400);
  assert.equal((await worker.fetch(signed(EVENT, { t: now() - 600 }), env, {})).status, 400, 'older than 5 minutes = replay');
  assert.equal((await worker.fetch(signed(EVENT, { t: now() + 600 }), env, {})).status, 400);
  assert.equal((await worker.fetch(signed({ ...EVENT, livemode: true }), env, {})).status, 400, 'a live event at a test Worker');
  // body changed after signing
  const good = signed(EVENT);
  const tampered = new Request(good.url, { method: 'POST', headers: good.headers, body: raw.replace('cs_test_abc12345', 'cs_test_hacked00') });
  assert.equal((await worker.fetch(tampered, env, {})).status, 400);
  assert.equal(calls.length, 0, 'the database was never called');
});

test('P2: a repeated event is answered 200 (so Stripe stops) and the database records it once', async () => {
  rpcAnswers.pay_event = () => ['duplicate', 200];
  const r = await worker.fetch(signed(EVENT), env, {});
  assert.equal(r.status, 200);
  assert.ok(logs.some((l) => l.includes('event_duplicate')));
});

test('webhook: wrong method, too large, and a database failure (Stripe retries)', async () => {
  assert.equal((await worker.fetch(new Request('https://api.example.com/hooks/stripe'), env, {})).status, 405);
  const big = new Request('https://api.example.com/hooks/stripe', { method: 'POST', body: 'x'.repeat(300 * 1024) });
  assert.equal((await worker.fetch(big, env, {})).status, 413);
  rpcAnswers.pay_event = () => [{ code: 'XX000' }, 500];
  assert.equal((await worker.fetch(signed(EVENT), env, {})).status, 502);
});

test('verifyStripe: several v1 signatures (secret rotation) and junk headers', async () => {
  const raw = '{"id":"evt_1"}'; const t = now();
  const good = createHmac('sha256', WHSEC).update(`${t}.${raw}`).digest('hex');
  assert.equal(await verifyStripe(raw, `t=${t},v1=${'0'.repeat(64)},v1=${good}`, WHSEC), true);
  for (const h of [null, '', 'v1=abc', `t=${t}`, `t=abc,v1=${good}`, `t=${t},v0=${good}`]) assert.equal(await verifyStripe(raw, h, WHSEC), false);
  assert.equal(await verifyStripe(raw, `t=${t},v1=${good}`, ''), false, 'no secret set = refuse');
});

test('form(): nested Stripe parameters', () => {
  const f = form({ a: 1, line_items: [{ price: 'p', quantity: 1 }], m: { k: 'v' }, skip: null });
  assert.equal(f.toString(), 'a=1&line_items%5B0%5D%5Bprice%5D=p&line_items%5B0%5D%5Bquantity%5D=1&m%5Bk%5D=v');
});

test('C4: payment logs hold no email, customer id, key or amount', async () => {
  await call('/auth/pay/checkout', { body: { price: 'sample_product', turnstile: 'tok-1234567890' } });
  await worker.fetch(signed(EVENT), env, {});
  const all = logs.join('\n');
  for (const secret of ['ana@example.com', 'cus_', 'fake-restricted-key', 'whsec_', 'price_FROM', '1000']) assert.equal(all.includes(secret), false, secret);
});
