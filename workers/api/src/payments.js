// Payments module (Phase 8, optional, OFF by default). Checklist rows P1–P5.
//
// This file is only part of the deployed Worker when the app turns payments on: index.js and auth.js import
// '#payments', which scripts/deploy.mjs points (wrangler "alias") at this file when shell.local.json says
// payments.enabled, and at payments-off.js otherwise. With payments off the Worker holds no payment code and
// no Stripe keys, and the paths below answer 404 (and 403 at the edge, where they aren't in the allow-list).
//
// Customer routes (signed in; through the same checks as every /auth/* request: our own page, locked cookies):
//   GET  /auth/pay/prices                                   -> what can be bought
//   GET  /auth/pay/mine                                     -> my access, purchases, subscriptions
//   POST /auth/pay/checkout  { price, member?, adult?, turnstile } -> { url } of Stripe's hosted Checkout (P1)
//   POST /auth/pay/portal                                   -> { url } of Stripe's hosted customer portal (P1)
// Stripe's events:
//   POST /hooks/stripe       signed by Stripe (P2); only then does the database change access (P4)
//
// Settings (never in the code):
//   STRIPE_KEY            Worker secret: a RESTRICTED key (rk_…) with only what these calls need; no refunds (P5)
//   STRIPE_WEBHOOK_SECRET Worker secret: the endpoint's signing secret (whsec_…)
//   STRIPE_LIVE           var: "true" only in production; events from the other mode are refused
// Prices: the browser sends only the app's price key ("sample_plan"); the Stripe price comes from the database (P3).
// Logs: request id, path, status, a fixed reason. Never an email, an amount, a card detail or a Stripe secret.

import { turnstileOk, serviceToken } from './index.js';
import { doorHeaders } from '../../../shared/door.js';

export const enabled = true;

const STRIPE = 'https://api.stripe.com/v1';
const MAX_EVENT_BYTES = 256 * 1024;
const TOLERANCE_SECONDS = 300;            // a signed event older than 5 minutes is refused (replay)
const enc = new TextEncoder();
const isId = (v) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const isKey = (v) => typeof v === 'string' && /^[a-z][a-z0-9_]{0,39}$/.test(v);

// Stripe takes form-encoded bodies, with nested keys like line_items[0][price].
export function form(obj, prefix = '', out = new URLSearchParams()) {
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === null) continue;
    const key = prefix ? `${prefix}[${k}]` : k;
    if (typeof v === 'object') form(v, key, out); else out.append(key, String(v));
  }
  return out;
}

async function stripe(env, path, params, idempotencyKey) {
  const headers = { authorization: `Bearer ${env.STRIPE_KEY}`, 'content-type': 'application/x-www-form-urlencoded' };
  if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;   // a retry never makes a second session
  const r = await fetch(`${STRIPE}${path}`, { method: 'POST', headers, body: form(params).toString() });
  const j = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, j };
}

// Only ever send the browser to Stripe's own pages.
const stripeUrl = (u, host) => {
  try { const x = new URL(u); return x.protocol === 'https:' && x.hostname === host ? x.toString() : null; } catch { return null; }
};

// ---------------------------------------------------------------- customer routes
// c = what auth.js already checked and built: { request, env, path, send, session, rpc, dbError, limit, ip, SESSION_CLEAR }
export async function handlePay(c) {
  const { request, env, path, send, session, rpc, dbError, limit, ip, SESSION_CLEAR } = c;
  const fail = (r, s, what) => {
    const code = r.j && r.j.code;
    if (code === '55000') return send(404, { error: 'payments_off' }, s.set, `${what}_off`);
    if (code === '23505') return send(409, { error: 'already_active' }, s.set, `${what}_already_active`);
    if (code === '54000') return send(429, { error: 'too_many' }, s.set, `${what}_too_many`);
    const [st, err] = dbError(r);
    return send(st, { error: err }, s.set, `${what}_${err}`);
  };

  if (request.method === 'GET' && (path === '/auth/pay/prices' || path === '/auth/pay/mine')) {
    const s = await session();
    if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
    const r = await rpc(env, path === '/auth/pay/prices' ? 'pay_prices' : 'pay_mine', s.access);
    if (!r.ok) return fail(r, s, path === '/auth/pay/prices' ? 'prices' : 'mine');
    return send(200, path === '/auth/pay/prices' ? { items: r.j } : r.j, s.set, path === '/auth/pay/prices' ? 'prices' : 'mine');
  }
  if (request.method !== 'POST') return send(405, { error: 'method_not_allowed' }, [], 'method');
  if (path !== '/auth/pay/checkout' && path !== '/auth/pay/portal') return send(404, { error: 'not_found' }, [], 'not_found');

  // JSON, small
  if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) return send(415, { error: 'unsupported_media_type' }, [], 'content_type');
  const raw = await request.text();
  if (enc.encode(raw).length > 2048) return send(413, { error: 'too_large' }, [], 'too_large');
  let b = {};
  if (raw) { try { b = JSON.parse(raw); } catch { return send(400, { error: 'bad_request' }, [], 'bad_json'); } }
  if (!b || typeof b !== 'object' || Array.isArray(b)) return send(400, { error: 'bad_request' }, [], 'bad_json');

  const s = await session();
  if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
  if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, s.set, 'rate_limit');

  if (path === '/auth/pay/portal') {
    const r = await rpc(env, 'pay_portal_customer', s.access);
    if (!r.ok) return fail(r, s, 'portal');
    const p = await stripe(env, '/billing_portal/sessions', { customer: r.j, return_url: `${env.APP_ORIGIN}/pay` });
    const url = p.ok && stripeUrl(p.j.url, 'billing.stripe.com');
    if (!url) return send(502, { error: 'upstream' }, s.set, `portal_stripe_${p.status}`);
    return send(200, { url }, s.set, 'portal');
  }

  // POST /auth/pay/checkout. Only the price KEY comes from the browser; anything else it sends
  // (a Stripe price id, an amount, a currency) is ignored (P3).
  if (!isKey(b.price)) return send(400, { error: 'invalid_fields' }, s.set, 'invalid_fields');
  if ((b.member !== undefined && b.member !== null && !isId(b.member)) || (b.adult !== undefined && b.adult !== null && !isId(b.adult))) {
    return send(400, { error: 'invalid_fields' }, s.set, 'invalid_fields');
  }
  const hosts = [new URL(env.APP_ORIGIN).hostname];
  if (!(await turnstileOk(env, b.turnstile, ip === 'no-ip' ? '' : ip, hosts))) return send(403, { error: 'verification_failed' }, s.set, 'turnstile');

  const start = await rpc(env, 'pay_checkout_start', s.access, { p_price_key: b.price, p_member: b.member || null, p_adult: b.adult || null });
  if (!start.ok) return fail(start, s, 'checkout');
  const st = start.j;
  const params = {
    mode: st.mode,
    line_items: [{ price: st.stripe_price_id, quantity: 1 }],
    client_reference_id: st.request_id,
    metadata: { request_id: st.request_id },
    success_url: `${env.APP_ORIGIN}/pay/done?r=${st.request_id}`,   // the thank-you page grants nothing (P4)
    cancel_url: `${env.APP_ORIGIN}/pay`,
  };
  if (st.customer) params.customer = st.customer;
  else {
    params.customer_email = st.email;
    if (st.mode === 'payment') params.customer_creation = 'always';   // so the portal and receipts work later
  }
  if (st.mode === 'subscription') params.subscription_data = { metadata: { request_id: st.request_id } };
  const cs = await stripe(env, '/checkout/sessions', params, `checkout-${st.request_id}`);
  const url = cs.ok && stripeUrl(cs.j.url, 'checkout.stripe.com');
  if (!url || typeof cs.j.id !== 'string') return send(502, { error: 'upstream' }, s.set, `checkout_stripe_${cs.status}`);
  const at = await rpc(env, 'pay_checkout_attach', s.access, { p_request: st.request_id, p_session: cs.j.id });
  if (!at.ok) return fail(at, s, 'checkout_attach');
  return send(200, { url }, s.set, 'checkout');
}

// ---------------------------------------------------------------- Stripe's signed events (P2)
const hex = (buf) => [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, '0')).join('');
function sameText(a, b) {                       // constant-time compare of two hex strings
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

// Stripe-Signature: t=<unix seconds>,v1=<hex HMAC-SHA256 of "t.body">[,v1=…]. Returns true only for a fresh, valid one.
export async function verifyStripe(raw, header, secret, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (typeof header !== 'string' || !secret) return false;
  let t = null; const sigs = [];
  for (const part of header.split(',')) {
    const [k, v] = part.split('=', 2).map((x) => (x || '').trim());
    if (k === 't' && /^\d{1,12}$/.test(v)) t = Number(v);
    if (k === 'v1' && /^[0-9a-f]{64}$/.test(v)) sigs.push(v);
  }
  if (t === null || sigs.length === 0 || Math.abs(nowSeconds - t) > TOLERANCE_SECONDS) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const mac = hex(await crypto.subtle.sign('HMAC', key, enc.encode(`${t}.${raw}`)));
  return sigs.some((sg) => sameText(sg, mac));
}

export async function stripeWebhook(request, env, log, rid) {
  const answer = (status, body, reason) => {
    log(status, reason);
    return new Response(JSON.stringify(body), { status,
      headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'x-request-id': rid } });
  };
  if (request.method !== 'POST') return answer(405, { error: 'method_not_allowed' }, 'method');
  const len = Number(request.headers.get('content-length') || 0);
  if (len > MAX_EVENT_BYTES) return answer(413, { error: 'too_large' }, 'too_large');
  const raw = await request.text();                         // the exact bytes Stripe signed
  if (enc.encode(raw).length > MAX_EVENT_BYTES) return answer(413, { error: 'too_large' }, 'too_large');
  if (!(await verifyStripe(raw, request.headers.get('stripe-signature'), env.STRIPE_WEBHOOK_SECRET))) {
    return answer(400, { error: 'bad_signature' }, 'bad_signature');
  }
  let ev;
  try { ev = JSON.parse(raw); } catch { return answer(400, { error: 'bad_request' }, 'bad_json'); }
  if (!ev || typeof ev !== 'object' || typeof ev.id !== 'string' || typeof ev.type !== 'string') return answer(400, { error: 'bad_request' }, 'not_an_event');
  if (Boolean(ev.livemode) !== (env.STRIPE_LIVE === 'true')) return answer(400, { error: 'wrong_mode' }, 'wrong_mode');

  const token = await serviceToken(env);
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/pay_event`, { method: 'POST',
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...doorHeaders(env) },
    body: JSON.stringify({ p_event: ev }) });
  const j = await r.json().catch(() => null);
  if (!r.ok) {
    const code = j && j.code;
    if (code === '55000') return answer(404, { error: 'payments_off' }, 'payments_off');
    if (code === '22023') return answer(400, { error: 'bad_request' }, 'db_rejected');
    return answer(502, { error: 'upstream' }, `db_${r.status}`);   // Stripe tries again later
  }
  const result = typeof j === 'string' ? j.slice(0, 40) : 'ok';
  return answer(200, { received: true }, `event_${result}`);
}

// ---------------------------------------------------------------- daily run
export async function payDaily(env, token) {
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/pay_daily`, { method: 'POST',
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...doorHeaders(env) }, body: '{}' });
  return r.ok ? r.json().catch(() => ({})) : { error: r.status };
}
