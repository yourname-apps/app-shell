// Customer accounts through the API Worker (Phase 7 step 6, checklist rows S7, S9, S11).
// The customer pages on app.<domain> call these; nothing in the browser ever talks to Supabase,
// and nothing in the browser ever sees a token.
//
//   POST /auth/signup            { email, password, name, lang, turnstile }  -> "check your email"
//   POST /auth/confirm           { token_hash, type: "email" | "recovery" }  -> signed in, or ready to reset
//   POST /auth/signin            { email, password, turnstile }              -> signed in, or { mfa_required }
//   POST /auth/mfa/verify        { code }                                    -> signed in (2-step done)
//   POST /auth/signout                                                       -> session ended at Supabase too
//   GET  /auth/me                                                            -> my profile, 2-step state, history
//   POST /auth/me                { name?, lang? }
//   POST /auth/password/forgot   { email, turnstile }                        -> always "if it exists, we sent a link"
//   POST /auth/password/reset    { password, code? }                         -> after the email link; all sessions end
//   POST /auth/password/change   { current, password }                       -> other sessions end
//   POST /auth/mfa/enroll                                                    -> QR code + secret for an authenticator app
//   POST /auth/mfa/enroll/verify { factor_id, code }                         -> 2-step on
//   POST /auth/mfa/disable       { code }                                    -> 2-step off
//
// Sessions (S11) live in locked cookies on api.<domain> only: HttpOnly (page scripts can't read them),
// Secure, SameSite=Strict, __Host- (no other subdomain can set or read them).
//   __Host-s     access token, at most 1 hour
//   __Host-r     refresh token, 30 minutes, renewed on every request: idle 30 minutes = signed out
//   __Host-mfa   5 minutes: password was right, waiting for the 2-step code (not a session)
//   __Host-reset 10 minutes: the email link was right, waiting for the new password (not a session)
// Every request: only from APP_ORIGIN, JSON, small; sign-up, sign-in and forgot also need Turnstile;
// per-address rate limits (AUTH_LIMITER per IP, SIGNIN_LIMITER per IP + email).
// Passwords: 12 to 72 characters (Supabase's limit) and not in Pwned Passwords (S9).
// History: every event goes to audit.customer_auth (user id, event, ok, country). Logs: request id,
// path, status, a fixed reason. Never an email, a password, a code, a token or a name.

import { BASE_HEADERS, turnstileOk, serviceToken } from './index.js';
import { isLeaked, CheckUnavailable } from './hibp.js';

const SESSION_MAX = 3600;        // access cookie never outlives the token
const IDLE_MAX = 1800;           // 30 minutes without a request = signed out
const enc = new TextEncoder();

// ---------------------------------------------------------------- small helpers
const isEmail = (v) => typeof v === 'string' && v.length <= 254 && /^[^@\s<>"]+@[^@\s<>"]+\.[^@\s<>"]+$/.test(v.trim());
const isCode = (v) => typeof v === 'string' && /^\d{6}$/.test(v);
const SVG_START = /^\s*(?:(?:<\?xml[^>]*\?>|<!--[\s\S]*?-->|<!DOCTYPE[^>]*>)\s*)*<svg[\s>]/i;
const isId = (v) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const pwLength = (v) => typeof v === 'string' && [...v].length >= 12 && enc.encode(v).length <= 72;

function claims(token) {
  try { return JSON.parse(atob(token.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))); } catch { return {}; }
}
function cookies(request) {
  const out = {};
  for (const part of (request.headers.get('cookie') || '').split(';')) {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const cookie = (name, value, maxAge) => `${name}=${value}; Max-Age=${maxAge}; Path=/; Secure; HttpOnly; SameSite=Strict`;
const clear = (name) => cookie(name, '', 0);
const sessionCookies = (s) => [cookie('__Host-s', s.access_token, Math.min(Number(s.expires_in) || SESSION_MAX, SESSION_MAX)),
  cookie('__Host-r', s.refresh_token, IDLE_MAX)];
const ALL_CLEAR = ['__Host-s', '__Host-r', '__Host-mfa', '__Host-reset'].map(clear);
// "Not signed in" clears only the session: a 2-step or reset step in progress keeps its own short cookie.
const SESSION_CLEAR = ['__Host-s', '__Host-r'].map(clear);

// ---------------------------------------------------------------- Supabase Auth calls
async function sb(env, path, { method = 'POST', token, body } = {}) {
  const headers = { apikey: env.SUPABASE_PUBLISHABLE_KEY, 'content-type': 'application/json' };
  if (token) headers.authorization = `Bearer ${token}`;
  const r = await fetch(`${env.SUPABASE_URL}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await r.json().catch(() => ({}));
  return { ok: r.ok, status: r.status, j };
}
const rpc = (env, fn, token, body = {}) => sb(env, `/rest/v1/rpc/${fn}`, { token, body });

async function verifiedTotp(env, token) {
  const u = await sb(env, '/auth/v1/user', { method: 'GET', token });
  if (!u.ok) return { user: null, factor: null };
  const f = (u.j.factors || []).find((x) => x.factor_type === 'totp' && x.status === 'verified') || null;
  return { user: u.j, factor: f };
}
async function passCode(env, token, factorId, code) {
  const ch = await sb(env, `/auth/v1/factors/${factorId}/challenge`, { token, body: {} });
  if (!ch.ok || !ch.j.id) return null;
  const v = await sb(env, `/auth/v1/factors/${factorId}/verify`, { token, body: { challenge_id: ch.j.id, code } });
  return v.ok && v.j.access_token ? v.j : null;
}

// ---------------------------------------------------------------- the router
export async function handleAuth(request, env, ctx, path, rid, log) {
  const origin = request.headers.get('origin');
  const cors = { 'access-control-allow-origin': env.APP_ORIGIN, 'access-control-allow-credentials': 'true', vary: 'Origin' };
  const send = (status, body, setCookies = [], reason = 'ok') => {
    log(status, reason);
    const h = new Headers({ ...BASE_HEADERS, ...cors, 'content-type': 'application/json; charset=utf-8', 'x-request-id': rid });
    for (const c of setCookies) h.append('set-cookie', c);
    return new Response(JSON.stringify(body), { status, headers: h });
  };
  // Only the app's own pages, from a browser (Origin), same site.
  if (!env.APP_ORIGIN || origin !== env.APP_ORIGIN) return send(403, { error: 'forbidden' }, [], 'origin');
  const site = request.headers.get('sec-fetch-site');
  if (site && site !== 'same-site' && site !== 'same-origin') return send(403, { error: 'forbidden' }, [], 'cross_site');
  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: { ...BASE_HEADERS, ...cors,
      'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' } });
  }

  const ip = request.headers.get('cf-connecting-ip') || 'no-ip';
  const country = request.cf && typeof request.cf.country === 'string' ? request.cf.country : null;
  const event = (user, name, ok) => {
    const p = serviceToken(env).then((t) => rpc(env, 'customer_event', t, { p_user: user || null, p_event: name, p_ok: ok, p_country: country }))
      .catch(() => console.log(JSON.stringify({ rid, event: 'history_failed' })));
    if (ctx && ctx.waitUntil) ctx.waitUntil(p);
    return p;
  };
  const notice = async (token, template, extra = {}) => {
    const me = await rpc(env, 'me', token);
    const u = await sb(env, '/auth/v1/user', { method: 'GET', token });
    if (!me.ok || !u.ok || !u.j.email) return;
    const lang = me.j.lang === 'es' ? 'es' : 'en';
    const data = { name: me.j.name, ...(typeof extra === 'function' ? extra(lang) : extra) };
    await env.JOBS.send({ id: crypto.randomUUID(), type: 'email', to: u.j.email, template, lang, data });
  };
  const limit = async (binding, key) => (await env[binding].limit({ key })).success;
  const c = cookies(request);

  // The signed-in session (refreshed if the access token is old). Renews the 30-minute idle cookie.
  async function session() {
    let access = c['__Host-s'];
    const set = [];
    const exp = access ? Number(claims(access).exp || 0) : 0;
    if (!access || exp * 1000 < Date.now() + 30_000) {
      if (!c['__Host-r']) return null;
      const r = await sb(env, '/auth/v1/token?grant_type=refresh_token', { body: { refresh_token: c['__Host-r'] } });
      if (!r.ok || !r.j.access_token) return null;
      access = r.j.access_token;
      set.push(...sessionCookies(r.j));
    } else if (c['__Host-r']) {
      set.push(cookie('__Host-r', c['__Host-r'], IDLE_MAX));        // sliding idle timer
    } else {
      return null;                                                  // idle cookie gone = signed out
    }
    return { access, set, user: claims(access).sub || null };
  }

  // GET /auth/me
  if (path === '/auth/me' && request.method === 'GET') {
    const s = await session();
    if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
    const me = await rpc(env, 'me', s.access);
    if (!me.ok) return send(me.status === 401 ? 401 : 403, { error: 'signed_out' }, SESSION_CLEAR, 'me_refused');
    const { user, factor } = await verifiedTotp(env, s.access);
    const cl = claims(s.access);
    return send(200, { ...me.j, email: user ? user.email : null, mfa: !!factor,
      token_lifetime: Number(cl.exp) - Number(cl.iat) || null }, s.set, 'me');
  }
  if (request.method !== 'POST') return send(405, { error: 'method_not_allowed' }, [], 'method');

  // Every POST: JSON, at most 4 KB.
  if (!(request.headers.get('content-type') || '').toLowerCase().startsWith('application/json')) return send(415, { error: 'unsupported_media_type' }, [], 'content_type');
  const raw = await request.text();
  if (enc.encode(raw).length > 4096) return send(413, { error: 'too_large' }, [], 'too_large');
  let b = {};
  if (raw) { try { b = JSON.parse(raw); } catch { return send(400, { error: 'bad_request' }, [], 'bad_json'); } }
  if (!b || typeof b !== 'object' || Array.isArray(b)) return send(400, { error: 'bad_request' }, [], 'bad_json');

  const hosts = [new URL(env.APP_ORIGIN).hostname];
  const human = () => turnstileOk(env, b.turnstile, ip === 'no-ip' ? '' : ip, hosts);
  const checkNewPassword = async (pw) => {
    if (!pwLength(pw)) return 'password_length';
    try { if (await isLeaked(pw)) return 'password_leaked'; } catch (e) { if (e instanceof CheckUnavailable) return 'check_unavailable'; throw e; }
    return null;
  };
  const pwError = (code) => send(code === 'check_unavailable' ? 503 : 400, { error: code }, [], code);

  switch (path) {
    case '/auth/signup': {
      if (!isEmail(b.email) || typeof b.name !== 'string' || !b.name.trim() || b.name.length > 100) return send(400, { error: 'invalid_fields' }, [], 'invalid_fields');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      if (!(await human())) return send(403, { error: 'verification_failed' }, [], 'turnstile');
      const bad = await checkNewPassword(b.password);
      if (bad) { await event(null, 'signup', false); return pwError(bad); }
      const r = await sb(env, '/auth/v1/signup', { body: { email: b.email.trim().toLowerCase(), password: b.password,
        data: { kind: 'customer', name: b.name.trim(), lang: b.lang === 'es' ? 'es' : 'en' } } });
      if (r.status === 429) return send(429, { error: 'too_many_requests' }, [], 'supabase_rate_limit');
      if (r.status === 422 && r.j.error_code === 'weak_password') return send(400, { error: 'password_leaked' }, [], 'weak_password');
      if (!r.ok && r.status !== 422) return send(502, { error: 'upstream' }, [], `signup_${r.status}`);
      await event(r.j && r.j.id, 'signup', r.ok);
      return send(200, { ok: true, check_email: true }, [], 'signup');        // same answer if the email is taken
    }

    case '/auth/confirm': {
      const type = b.type === 'recovery' ? 'recovery' : b.type === 'email' ? 'email' : null;
      if (!type || typeof b.token_hash !== 'string' || !/^[A-Za-z0-9_-]{8,256}$/.test(b.token_hash)) return send(400, { error: 'link_invalid' }, [], 'link_shape');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      const r = await sb(env, '/auth/v1/verify', { body: { type, token_hash: b.token_hash } });
      if (!r.ok || !r.j.access_token) { await event(null, type === 'email' ? 'confirm' : 'reset_request', false); return send(400, { error: 'link_invalid' }, [], 'link_refused'); }
      const user = r.j.user && r.j.user.id;
      if (type === 'recovery') return send(200, { ok: true, reset: true }, [cookie('__Host-reset', r.j.access_token, 600)], 'reset_ready');
      await event(user, 'confirm', true);
      return send(200, { ok: true, signed_in: true }, sessionCookies(r.j), 'confirmed');
    }

    case '/auth/signin': {
      if (!isEmail(b.email) || typeof b.password !== 'string' || b.password.length > 200) return send(400, { error: 'invalid_fields' }, [], 'invalid_fields');
      const email = b.email.trim().toLowerCase();
      const tag = [...new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(email)))].slice(0, 8).map((x) => x.toString(16).padStart(2, '0')).join('');
      if (!(await limit('AUTH_LIMITER', ip)) || !(await limit('SIGNIN_LIMITER', `${ip}:${tag}`))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      if (!(await human())) return send(403, { error: 'verification_failed' }, [], 'turnstile');
      const r = await sb(env, '/auth/v1/token?grant_type=password', { body: { email, password: b.password } });
      if (!r.ok || !r.j.access_token) {
        await event(null, 'signin', false);
        if (r.j && r.j.error_code === 'email_not_confirmed') return send(403, { error: 'email_not_confirmed' }, [], 'not_confirmed');
        return send(401, { error: 'wrong_email_or_password' }, [], 'signin_failed');
      }
      const user = r.j.user || {};
      if (!user.user_metadata || user.user_metadata.kind !== 'customer') {    // staff and service accounts can't use the app
        await sb(env, '/auth/v1/logout?scope=local', { token: r.j.access_token });
        return send(401, { error: 'wrong_email_or_password' }, [], 'not_customer');
      }
      const factor = (user.factors || []).find((x) => x.factor_type === 'totp' && x.status === 'verified');
      if (factor) {                                       // S11: the password alone is not enough
        await event(user.id, 'signin', true);
        return send(200, { ok: true, mfa_required: true }, [cookie('__Host-mfa', r.j.access_token, 300)], 'mfa_needed');
      }
      await event(user.id, 'signin', true);
      return send(200, { ok: true, signed_in: true }, sessionCookies(r.j), 'signed_in');
    }

    case '/auth/mfa/verify': {
      const t = c['__Host-mfa'];
      if (!t || !isCode(b.code)) return send(400, { error: 'code_wrong' }, [], 'mfa_input');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      const { user, factor } = await verifiedTotp(env, t);
      const s = factor && (await passCode(env, t, factor.id, b.code));
      await event(user && user.id, 'mfa', !!s);
      if (!s) return send(401, { error: 'code_wrong' }, [], 'mfa_failed');
      return send(200, { ok: true, signed_in: true }, [...sessionCookies(s), clear('__Host-mfa')], 'mfa_ok');
    }

    case '/auth/signout': {
      const s = await session();
      if (s) {
        await sb(env, '/auth/v1/logout?scope=local', { token: s.access });     // ends it at Supabase, not just here
        await event(s.user, 'signout', true);
      }
      return send(200, { ok: true }, ALL_CLEAR, 'signed_out');
    }

    case '/auth/me': {
      const s = await session();
      if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
      const args = {};
      if (b.name !== undefined) args.p_name = b.name;
      if (b.lang !== undefined) args.p_lang = b.lang;
      const r = await rpc(env, 'me_update', s.access, args);
      await event(s.user, 'profile_change', r.ok);
      if (!r.ok) return send(400, { error: 'invalid_fields' }, s.set, 'profile_refused');
      return send(200, r.j, s.set, 'profile_changed');
    }

    case '/auth/password/forgot': {
      if (!isEmail(b.email)) return send(400, { error: 'invalid_fields' }, [], 'invalid_fields');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      if (!(await human())) return send(403, { error: 'verification_failed' }, [], 'turnstile');
      const r = await sb(env, '/auth/v1/recover', { body: { email: b.email.trim().toLowerCase() } });
      if (r.status === 429) return send(429, { error: 'too_many_requests' }, [], 'supabase_rate_limit');
      await event(null, 'reset_request', r.ok);
      return send(200, { ok: true }, [], 'reset_requested');                   // same answer for every address
    }

    case '/auth/password/reset': {
      const t = c['__Host-reset'];
      if (!t) return send(400, { error: 'link_invalid' }, [], 'no_reset_cookie');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, [], 'rate_limit');
      const bad = await checkNewPassword(b.password);
      if (bad) return pwError(bad);
      let token = t;
      const { user, factor } = await verifiedTotp(env, t);
      if (!user) return send(400, { error: 'link_invalid' }, [clear('__Host-reset')], 'reset_expired');
      if (factor) {                                       // 2-step on: the code is needed to reset too
        if (!isCode(b.code)) return send(400, { error: 'mfa_required' }, [], 'reset_needs_code');
        const s = await passCode(env, t, factor.id, b.code);
        if (!s) { await event(user.id, 'password_reset', false); return send(401, { error: 'code_wrong' }, [], 'reset_code_wrong'); }
        token = s.access_token;
      }
      const r = await sb(env, '/auth/v1/user', { method: 'PUT', token, body: { password: b.password } });
      if (!r.ok) { await event(user.id, 'password_reset', false); return send(400, { error: r.j.error_code === 'weak_password' ? 'password_leaked' : 'reset_failed' }, [], 'reset_refused'); }
      await notice(token, 'password_changed');
      await sb(env, '/auth/v1/logout?scope=global', { token });                 // every session everywhere ends
      await event(user.id, 'password_reset', true);
      return send(200, { ok: true, sign_in: true }, ALL_CLEAR, 'reset_done');
    }

    case '/auth/password/change': {
      const s = await session();
      if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
      if (typeof b.current !== 'string' || b.current.length > 200) return send(400, { error: 'invalid_fields' }, s.set, 'invalid_fields');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, s.set, 'rate_limit');
      const bad = await checkNewPassword(b.password);
      if (bad) return pwError(bad);
      const u = await sb(env, '/auth/v1/user', { method: 'GET', token: s.access });
      if (!u.ok || !u.j.email) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'user_gone');
      const check = await sb(env, '/auth/v1/token?grant_type=password', { body: { email: u.j.email, password: b.current } });
      if (!check.ok || !check.j.access_token) { await event(s.user, 'password_change', false); return send(401, { error: 'current_wrong' }, s.set, 'current_wrong'); }
      await sb(env, '/auth/v1/logout?scope=local', { token: check.j.access_token });   // that check made a session: end it
      const r = await sb(env, '/auth/v1/user', { method: 'PUT', token: s.access, body: { password: b.password } });
      if (!r.ok) { await event(s.user, 'password_change', false); return send(400, { error: 'change_failed' }, s.set, 'change_refused'); }
      await sb(env, '/auth/v1/logout?scope=others', { token: s.access });       // other devices are signed out
      await notice(s.access, 'password_changed');
      await event(s.user, 'password_change', true);
      return send(200, { ok: true }, s.set, 'password_changed');
    }

    case '/auth/mfa/enroll': {
      const s = await session();
      if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, s.set, 'rate_limit');
      const u = await sb(env, '/auth/v1/user', { method: 'GET', token: s.access });
      for (const f of (u.j.factors || [])) {          // forget any half-finished earlier attempt
        if (f.status === 'unverified') await sb(env, `/auth/v1/factors/${f.id}`, { method: 'DELETE', token: s.access });
      }
      if ((u.j.factors || []).some((f) => f.status === 'verified')) return send(409, { error: 'mfa_already_on' }, s.set, 'mfa_already_on');
      const r = await sb(env, '/auth/v1/factors', { token: s.access, body: { factor_type: 'totp' } });
      // Supabase's REST answer holds the QR code as plain SVG text (its JS library adds the data: prefix
      // itself). Turn it into a data: image address the page can show with <img>; scripts never run there.
      const raw = r.j && r.j.totp && r.j.totp.qr_code;
      let qr = null;
      if (typeof raw === 'string' && raw.startsWith('data:image/svg+xml')) qr = raw;
      // The SVG may start with an <?xml ...?> line, comments (Supabase's: "<!-- Generated by SVGo -->") or a doctype.
      else if (typeof raw === 'string' && SVG_START.test(raw)) qr = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(raw.trim())}`;
      if (!r.ok || !isId(r.j.id) || !qr) {
        console.log(JSON.stringify({ rid, event: 'enroll_upstream', status: r.status, code: (r.j && (r.j.error_code || r.j.code)) || null,
          id_ok: isId(r.j && r.j.id), qr: typeof raw === 'string' ? (qr ? 'ok' : 'unknown_shape') : 'missing' }));
        return send(502, { error: 'upstream' }, s.set, 'enroll_failed');
      }
      return send(200, { factor_id: r.j.id, qr_code: qr, secret: r.j.totp.secret }, s.set, 'enroll_started');
    }

    case '/auth/mfa/enroll/verify': {
      const s = await session();
      if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
      if (!isId(b.factor_id) || !isCode(b.code)) return send(400, { error: 'code_wrong' }, s.set, 'mfa_input');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, s.set, 'rate_limit');
      const v = await passCode(env, s.access, b.factor_id, b.code);
      await event(s.user, 'mfa_on', !!v);
      if (!v) return send(401, { error: 'code_wrong' }, s.set, 'mfa_on_failed');
      await notice(v.access_token, 'mfa_changed', (l) => ({ state: l === 'es' ? 'activó' : 'on' }));
      return send(200, { ok: true, mfa: true }, sessionCookies(v), 'mfa_on');
    }

    case '/auth/mfa/disable': {
      const s = await session();
      if (!s) return send(401, { error: 'signed_out' }, SESSION_CLEAR, 'signed_out');
      if (!isCode(b.code)) return send(400, { error: 'code_wrong' }, s.set, 'mfa_input');
      if (!(await limit('AUTH_LIMITER', ip))) return send(429, { error: 'too_many_requests' }, s.set, 'rate_limit');
      const { factor } = await verifiedTotp(env, s.access);
      if (!factor) return send(409, { error: 'mfa_already_off' }, s.set, 'mfa_already_off');
      const v = await passCode(env, s.access, factor.id, b.code);       // a fresh code is needed to turn it off
      if (!v) { await event(s.user, 'mfa_off', false); return send(401, { error: 'code_wrong' }, s.set, 'mfa_off_failed'); }
      const d = await sb(env, `/auth/v1/factors/${factor.id}`, { method: 'DELETE', token: v.access_token });
      await event(s.user, 'mfa_off', d.ok);
      if (!d.ok) return send(502, { error: 'upstream' }, sessionCookies(v), 'mfa_off_refused');
      await notice(v.access_token, 'mfa_changed', (l) => ({ state: l === 'es' ? 'desactivó' : 'off' }));
      return send(200, { ok: true, mfa: false }, sessionCookies(v), 'mfa_off');
    }

    default:
      return send(404, { error: 'not_found' }, [], 'not_found');
  }
}
