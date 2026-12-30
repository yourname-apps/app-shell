// API Worker (generic app shell).
// Routes:
//   GET     /health        -> "ok"
//   OPTIONS /forms/sample  -> CORS preflight, only for the allowed sites
//   POST    /forms/sample  -> checks below, then api.submit_sample_form through the Data API
//   /auth/*                -> customer accounts (src/auth.js): sign-up, sign-in, 2-step, resets, my account
//   POST    /hooks/send-email -> Supabase's signed Send Email hook (src/hook.js): our own emails via the jobs queue
//   POST    /hooks/stripe  -> Stripe's signed events (src/payments.js; only when the payments module is built in)
//   anything else          -> 404
// Step 7: a daily run (Cron Trigger "41 10 * * *") calls api.daily_maintenance as the service account:
//   invites older than 7 days end, delete requests left 30 days are deleted (the customer gets an email),
//   the archive forgets entries past 2 years, and the owner gets a reminder (counts only) when requests
//   have waited 7 days or more.
// Order of checks on the form (cheapest first): allowed site (CORS) -> method -> per-IP rate limit
//   -> content type and size -> field validation -> Turnstile -> database.
// Settings come from the environment, never from the code:
//   ALLOWED_ORIGINS (var, from shell.local.json) · SUPABASE_URL (var, from shell.local.json)
//   TURNSTILE_SECRET, SUPABASE_PUBLISHABLE_KEY, SERVICE_EMAIL, SERVICE_PASSWORD (Worker secrets)
//   FORM_LIMITER (rate-limit binding in wrangler.jsonc)
//   Step 6: APP_ORIGIN (var) · SEND_EMAIL_HOOK_SECRET (Worker secret) · JOBS (queue) · AUTH_LIMITER, SIGNIN_LIMITER
//   Phase 8 (only with payments on): STRIPE_KEY, STRIPE_WEBHOOK_SECRET (Worker secrets) · STRIPE_LIVE (var)
// Logs carry a request ID, the path, the status and a short reason. Never names, emails or messages (C4).

import { doorHeaders, signInHeaders } from '../../../shared/door.js';
import { handleAuth } from './auth.js';
import { sendEmailHook } from './hook.js';
import * as pay from '#payments';   // payments.js, or payments-off.js when the module is off (wrangler alias)

const MAX_BODY_BYTES = 10_000;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
export const BASE_HEADERS = {
  'cache-control': 'no-store',                                        // nothing here may be cached
  'x-content-type-options': 'nosniff',                                // browsers must not guess types
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",  // an API response is never a page
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',  // no browser features
  'cross-origin-resource-policy': 'same-origin',                     // other sites can't embed responses
  'strict-transport-security': 'max-age=15552000; includeSubDomains',   // browsers use HTTPS only, 6 months
};

export function json(status, body, extra, rid) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...BASE_HEADERS, 'content-type': 'application/json; charset=utf-8', 'x-request-id': rid, ...extra },
  });
}

function allowedOrigins(env) {
  return String(env.ALLOWED_ORIGINS || '').split(',').map((s) => s.trim()).filter(Boolean);
}

function validFields(b) {
  const text = (v, max) => typeof v === 'string' && v.trim().length > 0 && v.length <= max;
  return !!b && typeof b === 'object'
    && text(b.name, 100) && text(b.email, 254) && EMAIL_RE.test(b.email.trim()) && text(b.message, 2000);
}

// Turnstile: ask Cloudflare whether the token from the page is real, fresh and for our own site.
export async function turnstileOk(env, token, ip, allowedHosts) {
  if (typeof token !== 'string' || token.length < 10 || token.length > 2048) return false;
  const form = new FormData();
  form.append('secret', env.TURNSTILE_SECRET);
  form.append('response', token);
  if (ip) form.append('remoteip', ip);
  const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
  if (!r.ok) return false;
  const j = await r.json();
  return j.success === true && (!j.hostname || allowedHosts.includes(j.hostname));
}

// The service account's one-role token (app_public). Cached until a minute before it expires.
let cached = { token: null, expires: 0 };
export function _resetTokenCache() { cached = { token: null, expires: 0 }; }   // for tests only

export async function serviceToken(env) {
  const now = Date.now();
  if (cached.token && now < cached.expires - 60_000) return cached.token;
  const r = await fetch(`${env.SUPABASE_URL}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, 'content-type': 'application/json', ...(await signInHeaders(env)) },
    body: JSON.stringify({ email: env.SERVICE_EMAIL, password: env.SERVICE_PASSWORD }),
  });
  if (!r.ok) throw new Error(`sign-in failed (${r.status})`);
  const j = await r.json();
  cached = { token: j.access_token, expires: now + (Number(j.expires_in) || 3600) * 1000 };
  return cached.token;
}

export default {
  async fetch(request, env, ctx) {
    const rid = crypto.randomUUID();
    const url = new URL(request.url);
    const log = (status, reason) =>
      console.log(JSON.stringify({ rid, method: request.method, path: url.pathname, status, reason }));

    try {
      if (url.pathname === '/health' && request.method === 'GET') {
        return new Response('ok', { headers: { ...BASE_HEADERS, 'content-type': 'text/plain; charset=utf-8', 'x-request-id': rid } });
      }
      if (url.pathname.startsWith('/auth/')) return await handleAuth(request, env, ctx, url.pathname, rid, log);
      if (url.pathname === '/hooks/send-email') return await sendEmailHook(request, env, log);
      if (url.pathname === '/hooks/stripe') {              // Phase 8: only when the payments module is built in
        if (!pay.enabled) { log(404, 'not_found'); return json(404, { error: 'not_found' }, {}, rid); }
        return await pay.stripeWebhook(request, env, log, rid);
      }
      if (url.pathname !== '/forms/sample') { log(404, 'not_found'); return json(404, { error: 'not_found' }, {}, rid); }

      // 1. Only our own sites may use the form (CORS). No Origin header = not a browser on our site = refused.
      const allowed = allowedOrigins(env);
      const origin = request.headers.get('origin');
      if (!origin || !allowed.includes(origin)) { log(403, 'origin'); return json(403, { error: 'forbidden' }, {}, rid); }
      const cors = { 'access-control-allow-origin': origin, vary: 'Origin' };

      if (request.method === 'OPTIONS') {
        return new Response(null, { status: 204, headers: { ...BASE_HEADERS, ...cors,
          'access-control-allow-methods': 'POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' } });
      }
      if (request.method !== 'POST') { log(405, 'method'); return json(405, { error: 'method_not_allowed' }, { ...cors, allow: 'POST, OPTIONS' }, rid); }

      // 2. Per-IP rate limit (Workers rate-limit binding), before any slower work.
      const ip = request.headers.get('cf-connecting-ip') || '';
      const { success } = await env.FORM_LIMITER.limit({ key: ip || 'no-ip' });
      if (!success) { log(429, 'rate_limit'); return json(429, { error: 'too_many_requests' }, { ...cors, 'retry-after': '60' }, rid); }

      // 3. Shape of the request: JSON only, small, well-formed fields.
      if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) {
        log(415, 'content_type'); return json(415, { error: 'unsupported_media_type' }, cors, rid);
      }
      const raw = await request.text();
      if (new TextEncoder().encode(raw).length > MAX_BODY_BYTES) { log(413, 'too_large'); return json(413, { error: 'too_large' }, cors, rid); }
      let body;
      try { body = JSON.parse(raw); } catch { log(400, 'bad_json'); return json(400, { error: 'bad_request' }, cors, rid); }
      if (!validFields(body)) { log(400, 'invalid_fields'); return json(400, { error: 'invalid_fields' }, cors, rid); }

      // 4. A person, not a script (Turnstile).
      const hosts = allowed.map((o) => new URL(o).hostname);
      if (!(await turnstileOk(env, body.turnstileToken, ip, hosts))) { log(403, 'turnstile'); return json(403, { error: 'verification_failed' }, cors, rid); }

      // 5. Save through the one insert-only function, with the app_public token.
      const token = await serviceToken(env);
      const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/submit_sample_form`, {
        method: 'POST',
        headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...doorHeaders(env) },
        body: JSON.stringify({ p_name: body.name, p_email: body.email, p_message: body.message }),
      });
      if (r.status === 400) { log(400, 'db_rejected'); return json(400, { error: 'invalid_fields' }, cors, rid); }
      if (!r.ok) { log(502, `db_${r.status}`); return json(502, { error: 'upstream' }, cors, rid); }

      log(201, 'saved');
      return json(201, { ok: true }, cors, rid);
    } catch {
      log(500, 'exception');   // the error text is not logged: it could contain form input
      return json(500, { error: 'internal' }, {}, rid);
    }
  },

  async scheduled(event, env, ctx) {
    const rid = crypto.randomUUID();
    const log = (reason, extra = {}) => console.log(JSON.stringify({ rid, event: 'daily', reason, ...extra }));
    try {
      const token = await serviceToken(env);
      const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/daily_maintenance`, { method: 'POST',
        headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...doorHeaders(env) }, body: '{}' });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) { log('db_refused', { status: r.status }); throw new Error('daily run refused'); }
      for (const t of Array.isArray(d.tell) ? d.tell : []) {             // automatic deletes: tell each customer
        if (t && t.email) await env.JOBS.send({ id: crypto.randomUUID(), type: 'email', to: t.email, template: 'account_deleted',
          lang: t.lang === 'es' ? 'es' : 'en', data: { name: t.name || '' } });
      }
      if (Number(d.overdue) > 0) {                                       // the owner: counts only, no names
        await env.JOBS.send({ id: crypto.randomUUID(), type: 'owner_email', template: 'owner_delete_reminder',
          data: { count: Number(d.overdue) } });
      }
      let expired;
      if (pay.enabled) expired = (await pay.payDaily(env, token)).expired_checkouts;   // Phase 8: unfinished checkouts
      log('done', { invites_ended: d.invites_ended, overdue: d.overdue, auto_deleted: d.auto_deleted, archive_purged: d.archive_purged, expired_checkouts: expired });
    } catch (e) {
      log('failed');
      throw e;                                                           // a failed run shows as failed in Cloudflare
    }
  },
};
