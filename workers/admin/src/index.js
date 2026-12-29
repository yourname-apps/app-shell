// Admin kit (generic app shell, Phase 7 step 4, checklist rows S1, S3, S6).
// One Worker on admin.<your domain>, behind Cloudflare Access (owner and admin, GitHub or Google).
// It serves a small page (People, Roles, AI activity; English or Spanish) and a tiny JSON API.
//
// Every request, in this order:
//   1. Access token check (src/access.js). No valid token = 401, and no file is served at all.
//   2. Rate limit per person (ADMIN_LIMITER).
//   3. API writes only from this site's own page: POST, JSON, same Origin (stops cross-site forms).
//   4. The database function, with the admin kit's own one-role token (app_admin) and the
//      person's email as p_actor. The DATABASE decides: owner/admin only, nobody changes
//      themselves, only an owner manages owners and admins, the last owner is protected.
// Strict headers on everything: no scripts but our own file, no framing, no caching.
// Worker logs carry only a request id, the path, the status and a short reason: never an email or data.
// Settings (never in the code):
//   PUBLIC_URL, ACCESS_TEAM, ACCESS_AUD, SUPABASE_URL (vars, from shell.local.json via scripts/deploy.mjs)
//   SUPABASE_PUBLISHABLE_KEY, ADMIN_EMAIL, ADMIN_PASSWORD (Worker secrets)
//   ASSETS (the page's files), ADMIN_LIMITER and TEST_LIMITER (rate limits), JOBS (the jobs queue: step 5 test buttons)
//   Phase 8: PAYMENTS (var, "true" only when the app turns payments on) opens GET /api/payments and POST /api/prices/save;
//   otherwise both answer 404 and the page hides its Payments tab. Refunds stay in the Stripe dashboard.

import { accessUser } from './access.js';
import { adminCall } from './db.js';

const COMMON = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-opener-policy': 'same-origin',
  'cross-origin-resource-policy': 'same-origin',
  'strict-transport-security': 'max-age=15552000; includeSubDomains',   // HTTPS only, 6 months
};
// The page may run only our own script and style files, talk only to this site, and never
// build HTML from text (Trusted Types): data is always shown as plain text.
export const PAGE_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
  + "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'; "
  + "require-trusted-types-for 'script'; trusted-types 'none'";
const API_CSP = "default-src 'none'; frame-ancestors 'none'";

const json = (status, body, rid) => new Response(JSON.stringify(body), {
  status, headers: { ...COMMON, 'content-security-policy': API_CSP, 'content-type': 'application/json', 'x-request-id': rid },
});

// ---------------------------------------------------------------- input checks
// The database checks everything again; these stop junk early and keep requests small.
const isEmail = (v) => typeof v === 'string' && v.length <= 254 && /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(v.trim());
const isName = (v) => typeof v === 'string' && v.trim().length >= 1 && v.trim().length <= 100;
const isLabel = (v) => typeof v === 'string' && v.trim().length >= 1 && v.trim().length <= 60;
const isRole = (v) => typeof v === 'string' && /^[a-z][a-z0-9_]{1,39}$/.test(v);
const isTable = (v) => typeof v === 'string' && /^[a-z][a-z0-9_]{0,62}$/.test(v);
const isId = (v) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const isBool = (v) => typeof v === 'boolean';

// Each write: the fields it needs, and the database function it calls.
export const ACTIONS = {
  '/api/staff/add': {
    check: (b) => isEmail(b.email) && isName(b.name),
    fn: 'admin_staff_add', params: (b) => ({ p_email: b.email.trim().toLowerCase(), p_name: b.name.trim() }),
  },
  '/api/staff/update': {
    check: (b) => isId(b.staff) && (b.name === undefined || isName(b.name)) && (b.active === undefined || isBool(b.active))
      && (b.name !== undefined || b.active !== undefined),
    fn: 'admin_staff_update',
    params: (b) => ({ p_staff: b.staff, p_name: b.name === undefined ? null : b.name.trim(), p_active: b.active === undefined ? null : b.active }),
  },
  '/api/staff/role': {
    check: (b) => isId(b.staff) && isRole(b.role) && isBool(b.on),
    fn: 'admin_staff_role', params: (b) => ({ p_staff: b.staff, p_role: b.role, p_on: b.on }),
  },
  '/api/role/save': {
    check: (b) => isRole(b.role) && isLabel(b.label_en) && isLabel(b.label_es),
    fn: 'admin_role_save', params: (b) => ({ p_role: b.role, p_label_en: b.label_en.trim(), p_label_es: b.label_es.trim() }),
  },
  '/api/role/delete': {
    check: (b) => isRole(b.role),
    fn: 'admin_role_delete', params: (b) => ({ p_role: b.role }),
  },
  '/api/grant': {
    check: (b) => isRole(b.role) && isTable(b.table) && [b.read, b.add, b.edit, b.delete].every(isBool),
    fn: 'admin_grant',
    params: (b) => ({ p_role: b.role, p_table: b.table, p_read: b.read, p_add: b.add, p_edit: b.edit, p_delete: b.delete }),
  },
  // Step 7: delete requests. The database enforces the windows (restore only in the first 3 days,
  // delete only after them); the customer is told by email either way.
  // Phase 8 (payments on only): keep the price list. The Stripe price id is checked again by the database.
  '/api/prices/save': {
    check: (b) => /^[a-z][a-z0-9_]{0,39}$/.test(b.key) && isName(b.name) && typeof b.stripe_price === 'string'
      && /^price_[A-Za-z0-9_]{8,64}$/.test(b.stripe_price) && (b.mode === 'payment' || b.mode === 'subscription')
      && Number.isInteger(b.amount_cents) && b.amount_cents >= 50 && b.amount_cents <= 100000000
      && typeof b.currency === 'string' && /^[a-z]{3}$/.test(b.currency)
      && (b.mode === 'payment' ? b.interval === null || b.interval === undefined : b.interval === 'month' || b.interval === 'year')
      && /^[a-z][a-z0-9_]{0,39}$/.test(b.grants) && isBool(b.active),
    fn: 'admin_price_save',
    params: (b) => ({ p_key: b.key, p_name: b.name.trim(), p_stripe_price: b.stripe_price, p_mode: b.mode, p_amount_cents: b.amount_cents,
      p_currency: b.currency, p_interval: b.mode === 'payment' ? null : b.interval, p_grants: b.grants, p_active: b.active }),
    payments: true,
  },
  '/api/deletes/restore': {
    check: (b) => Number.isInteger(b.id) && b.id > 0,
    fn: 'admin_delete_restore', params: (b) => ({ p_id: b.id }),
    after: (env, d) => d && d.email && { type: 'email', to: d.email, template: 'account_restored', lang: d.lang === 'es' ? 'es' : 'en',
      data: { name: d.name || '', link: `${env.APP_ORIGIN}/signin` } },
  },
  '/api/deletes/delete': {
    check: (b) => Number.isInteger(b.id) && b.id > 0,
    fn: 'admin_delete_now', params: (b) => ({ p_id: b.id }),
    after: (env, d) => d && d.email && { type: 'email', to: d.email, template: 'account_deleted', lang: d.lang === 'es' ? 'es' : 'en',
      data: { name: d.name || '' } },
  },
};

/** A write must come from our own page: same Origin, a same-origin fetch, JSON. */
export function sameSite(request, env) {
  const own = new URL(String(env.PUBLIC_URL)).origin;
  if (request.headers.get('origin') !== own) return false;
  const site = request.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') return false;
  return (request.headers.get('content-type') || '').split(';')[0].trim() === 'application/json';
}

// Step 5 test buttons. Both go only to the signed-in person, so they can't be used to email anyone else.
//   /api/test/email -> one "test" email to your own (Access-verified) address
//   /api/test/fail  -> one job made to fail: retries, then the dead-letter alert to ALERT_EMAIL (S4)
// The database must first confirm you are an active owner or admin (same check as every screen).
async function testJob(env, email, path, body) {
  const me = await adminCall(env, 'admin_overview', { p_actor: email });
  if (!me.ok) return me;
  const id = crypto.randomUUID();
  if (path === '/api/test/email') {
    const name = me.data && me.data.me && typeof me.data.me.name === 'string' ? me.data.me.name : '';
    await env.JOBS.send({ id, type: 'email', to: email, template: 'test', lang: body.lang === 'es' ? 'es' : 'en', data: { name } });
  } else {
    await env.JOBS.send({ id, type: 'test_fail' });
  }
  return { ok: true, data: { queued: true, job: id } };
}

async function api(request, env, email, path, rid, log) {
  const reply = (status, body, reason) => { log(status, reason); return json(status, body, rid); };
  const fromDb = (res, reason) => res.ok
    ? reply(200, res.data ?? { ok: true }, reason)
    : reply(res.status, { error: res.message }, `${reason}_refused`);

  if (request.method === 'GET') {
    if (path === '/api/overview') return fromDb(await adminCall(env, 'admin_overview', { p_actor: email }), 'overview');
    if (path === '/api/deletes') return fromDb(await adminCall(env, 'admin_delete_requests', { p_actor: email }), 'deletes');
    if (path === '/api/payments') {                 // Phase 8: only when the app turns payments on
      if (env.PAYMENTS !== 'true') return reply(404, { error: 'not found' }, 'not_found');
      return fromDb(await adminCall(env, 'admin_payments', { p_actor: email }), 'payments');
    }
    if (path === '/api/activity') {
      const n = Number(new URL(request.url).searchParams.get('limit') || 50);
      const limit = Number.isInteger(n) ? Math.min(Math.max(n, 1), 200) : 50;
      return fromDb(await adminCall(env, 'admin_activity', { p_actor: email, p_limit: limit }), 'activity');
    }
    return reply(404, { error: 'not found' }, 'not_found');
  }
  if (request.method !== 'POST') return reply(405, { error: 'method not allowed' }, 'method');
  const isTest = path === '/api/test/email' || path === '/api/test/fail';
  const action = ACTIONS[path];
  if (!action && !isTest) return reply(404, { error: 'not found' }, 'not_found');
  if (action && action.payments && env.PAYMENTS !== 'true') return reply(404, { error: 'not found' }, 'not_found');
  if (!sameSite(request, env)) return reply(403, { error: 'refused: not from this page' }, 'cross_site');
  const text = await request.text();
  if (text.length > 4096) return reply(413, { error: 'too large' }, 'too_large');
  let body;
  try { body = JSON.parse(text); } catch { return reply(400, { error: 'not valid JSON' }, 'bad_json'); }
  const valid = body && typeof body === 'object' && !Array.isArray(body)
    && (isTest ? (body.lang === undefined || body.lang === 'en' || body.lang === 'es') : action.check(body));
  if (!valid) return reply(400, { error: 'a value is missing or not in the allowed format' }, 'bad_input');
  if (isTest && !(await env.TEST_LIMITER.limit({ key: email })).success) {
    return reply(429, { error: 'too many requests, wait a minute' }, 'test_rate_limit');
  }
  if (isTest) return fromDb(await testJob(env, email, path, body), path === '/api/test/email' ? 'test_email' : 'test_fail');
  const res = await adminCall(env, action.fn, { p_actor: email, ...action.params(body) });
  if (res.ok && action.after) {
    const job = action.after(env, res.data);
    if (job) await env.JOBS.send({ id: crypto.randomUUID(), ...job });
    return reply(200, { ok: true }, action.fn);                  // the customer's details stay out of the answer
  }
  return fromDb(res, action.fn);
}

export default {
  async fetch(request, env, ctx) {
    const rid = crypto.randomUUID();
    const path = new URL(request.url).pathname;
    const log = (status, reason) => console.log(JSON.stringify({ rid, path, status, reason }));
    try {
      // 1. Only people Access signed in for THIS app. Nothing else is looked at before this.
      let email;
      try { email = await accessUser(env, request); } catch (e) {
        log(401, e.message === 'access_keys_unavailable' ? 'access_keys_unavailable' : 'not_signed_in');
        return json(401, { error: 'sign in through Cloudflare Access' }, rid);
      }
      // 2. Rate limit per person (the counter stays inside Cloudflare; nothing is logged).
      const { success } = await env.ADMIN_LIMITER.limit({ key: email });
      if (!success) {
        log(429, 'rate_limit');
        const r = json(429, { error: 'too many requests, wait a minute' }, rid);
        r.headers.set('retry-after', '60');
        return r;
      }
      // 3. The API, or the page's own files.
      if (path === '/api' || path.startsWith('/api/')) return await api(request, env, email, path, rid, log);
      if (request.method !== 'GET' && request.method !== 'HEAD') {
        log(405, 'method');
        return json(405, { error: 'method not allowed' }, rid);
      }
      const file = await env.ASSETS.fetch(request);
      const res = new Response(file.body, file);
      for (const [k, v] of Object.entries(COMMON)) res.headers.set(k, v);
      res.headers.set('content-security-policy', PAGE_CSP);
      res.headers.set('x-request-id', rid);
      log(res.status, 'page');
      return res;
    } catch {
      log(500, 'internal');
      return json(500, { error: 'something went wrong, try again in a minute' }, rid);
    }
  },
};
