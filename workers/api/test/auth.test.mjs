// Customer account tests (step 6: S7, S9, S11). Offline: a fake Supabase Auth with real state
// (users, sessions, codes, revoked tokens), fake Turnstile, fake Pwned Passwords and a fake queue.
// Run with: npm run test:worker
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import worker, { _resetTokenCache } from '../src/index.js';
import { verifyWebhook } from '../src/hook.js';

const APP = 'https://app.example.com';
const SB = 'https://db.example.test';
const HOOK_SECRET = 'v1,whsec_' + Buffer.from('a-test-hook-secret-of-32-bytes!!').toString('base64');
const LEAKED = 'password1234';                   // treated as leaked by the fake list
const GOOD = 'blue tractor sings at dawn';
const realFetch = globalThis.fetch;
let db, calls, logs, realLog, jobs, turnstile, hibpDown, limits;

const b64url = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
function issue(user, aal = 'aal1', life = 3600) {
  const now = Math.floor(Date.now() / 1000);
  const access = `h.${b64url({ sub: user.id, aal, iat: now, exp: now + life, role: 'authenticated' })}.${Math.random().toString(36).slice(2)}`;
  const refresh = `r-${Math.random().toString(36).slice(2)}`;
  db.tokens.set(access, { user: user.id, aal, alive: true });
  db.refresh.set(refresh, { user: user.id, aal, alive: true });
  return { access_token: access, refresh_token: refresh, expires_in: life, user: view(user) };
}
const view = (u) => ({ id: u.id, email: u.email, user_metadata: u.meta, factors: u.factors });
function addUser(email, password, meta = { kind: 'customer', name: 'Ana', lang: 'en' }, confirmed = true) {
  const u = { id: `0000000${db.users.length}-0000-4000-8000-000000000000`.slice(-36).replace(/^.{8}/, String(db.users.length).padStart(8, '0')),
    email, password, meta, confirmed, factors: [] };
  db.users.push(u); db.profiles.set(u.id, { name: meta.name || 'x', lang: meta.lang || 'en' });
  return u;
}
const byToken = (t) => { const s = db.tokens.get(t); return s && s.alive ? db.users.find((u) => u.id === s.user) : null; };

function fakeSupabase(url, init) {
  const u = new URL(url); const p = u.pathname; const method = init.method || 'GET';
  const body = init.body ? JSON.parse(init.body) : {};
  const tok = (init.headers.authorization || '').replace('Bearer ', '');
  const me = byToken(tok);
  const J = (o, s = 200) => Response.json(o, { status: s });
  if (p === '/auth/v1/token' && u.searchParams.get('grant_type') === 'password') {
    if (body.email === 'service@example.com') { const s = { id: 'svc' }; return J({ access_token: 'svc-token', expires_in: 3600, user: s }); }
    const user = db.users.find((x) => x.email === body.email);
    if (!user || user.password !== body.password) return J({ error_code: 'invalid_credentials' }, 400);
    if (!user.confirmed) return J({ error_code: 'email_not_confirmed' }, 400);
    return J(issue(user));
  }
  if (p === '/auth/v1/token') {
    const r = db.refresh.get(body.refresh_token);
    if (!r || !r.alive) return J({ error_code: 'refresh_token_not_found' }, 400);
    r.alive = false;
    return J(issue(db.users.find((x) => x.id === r.user), r.aal));
  }
  if (p === '/auth/v1/signup') {
    if (db.users.some((x) => x.email === body.email)) return J({ id: 'fake-obfuscated', identities: [] });   // what Supabase sends for a taken address
    const user = addUser(body.email, body.password, body.data, false);
    db.verify.set(`h${user.id.slice(0, 8)}confirm`, { user: user.id, type: 'email' });
    return J(view(user));
  }
  if (p === '/auth/v1/verify') {
    const v = db.verify.get(body.token_hash);
    if (!v || v.type !== body.type) return J({ error_code: 'otp_expired' }, 403);
    db.verify.delete(body.token_hash);                                   // single use
    const user = db.users.find((x) => x.id === v.user); user.confirmed = true;
    return J(issue(user));
  }
  if (p === '/auth/v1/recover') {
    const user = db.users.find((x) => x.email === body.email);
    if (user) db.verify.set(`h${user.id.slice(0, 8)}reset`, { user: user.id, type: 'recovery' });
    return J({});
  }
  if (p === '/auth/v1/logout') {
    const scope = u.searchParams.get('scope');
    const s = db.tokens.get(tok); if (!s) return J({}, 401);
    db.logouts.push(scope);
    for (const [t, x] of [...db.tokens, ...db.refresh]) {
      if (x.user !== s.user) continue;
      if (scope === 'global' || (scope === 'local' && t === tok) || (scope === 'others' && t !== tok)) x.alive = false;
    }
    if (scope === 'local') for (const x of db.refresh.values()) if (x.user === s.user && x.aal === s.aal) x.alive = false;
    return new Response(null, { status: 204 });
  }
  if (p === '/auth/v1/user' && method === 'GET') return me ? J(view(me)) : J({}, 401);
  if (p === '/auth/v1/user' && method === 'PUT') {
    if (!me) return J({}, 401);
    if (me.factors.some((f) => f.status === 'verified') && db.tokens.get(tok).aal !== 'aal2') return J({ error_code: 'insufficient_aal' }, 403);
    me.password = body.password; return J(view(me));
  }
  const fm = p.match(/^\/auth\/v1\/factors(?:\/([^/]+))?(?:\/(challenge|verify))?$/);
  if (fm) {
    if (!me) return J({}, 401);
    const [, id, act] = fm;
    if (!id && method === 'POST') { const f = { id: '11111111-2222-4333-8444-555555555555', factor_type: 'totp', status: 'unverified' }; me.factors.push(f);
      return J({ id: f.id, totp: { qr_code: '<?xml version="1.0"?>\n<!-- Generated by SVGo -->\n<svg width="10" height="10"\n xmlns="http://www.w3.org/2000/svg"><rect width="10" height="10"/></svg>', secret: 'SECRET', uri: 'otpauth://x' } }); }
    if (method === 'DELETE') { me.factors = me.factors.filter((f) => f.id !== id); return J({ id }); }
    if (act === 'challenge') return J({ id: 'ch-1' });
    if (act === 'verify') {
      if (body.code !== '123456') return J({ error_code: 'mfa_verification_failed' }, 422);
      me.factors.find((f) => f.id === id).status = 'verified';
      return J(issue(me, 'aal2'));
    }
  }
  if (p === '/rest/v1/rpc/customer_event') { assert.equal(tok, 'svc-token'); db.events.push(body); return new Response(null, { status: 204 }); }
  if (p === '/rest/v1/rpc/me') { if (!me) return J({ code: '42501' }, 401); const pr = db.profiles.get(me.id);
    return J({ id: me.id, name: pr.name, lang: pr.lang, status: pr.status || 'active', history: db.events.filter((e) => e.p_user === me.id) }); }
  if (p === '/rest/v1/rpc/me_update') { if (!me) return J({}, 401); const pr = db.profiles.get(me.id);
    if (body.p_lang && !['en', 'es'].includes(body.p_lang)) return J({ code: '22023' }, 400);
    Object.assign(pr, body.p_name ? { name: body.p_name } : {}, body.p_lang ? { lang: body.p_lang } : {}); return J({ id: me.id, ...pr }); }
  // ---- step 7 (the database itself is tested by pgTAP; here only what the Worker sends and does)
  const active = me && (db.profiles.get(me.id).status || 'active') === 'active';
  if (p === '/rest/v1/rpc/my_members') { if (!active) return J({ code: '42501' }, 403); return J(db.members.filter((m) => m.holder === me.id)); }
  if (p === '/rest/v1/rpc/member_add') { if (!active) return J({ code: '42501' }, 403);
    const m = { id: '22222222-0000-4000-8000-00000000000' + db.members.length, holder: me.id, name: body.p_name, email: body.p_email, birth_year: body.p_birth_year };
    db.members.push(m); db.rpc.push({ fn: 'member_add', body }); return J(m); }
  if (p === '/rest/v1/rpc/member_update' || p === '/rest/v1/rpc/member_remove') {
    const m = db.members.find((x) => x.id === body.p_id && me && x.holder === me.id);
    if (!active || !m) return J({ code: '42501' }, 403); return J({ id: m.id }); }
  if (p === '/rest/v1/rpc/my_links') { if (!active) return J({ code: '42501' }, 403); return J([]); }
  if (p === '/rest/v1/rpc/link_respond' || p === '/rest/v1/rpc/link_end') { if (!active) return J({ code: '42501' }, 403); return J({ code: 'P0002' }, 404); }
  if (p === '/rest/v1/rpc/link_invite') { assert.equal(tok, 'svc-token'); db.rpc.push({ fn: 'link_invite', body });
    const t = db.users.find((x) => x.email === body.p_email.toLowerCase());
    if (!t) return J({ ok: false, found: false, notify: null });
    return J({ ok: true, found: true, notify: { email: t.email, lang: db.profiles.get(t.id).lang, name: db.profiles.get(t.id).name, inviter: db.profiles.get(body.p_user).name } }); }
  if (p === '/rest/v1/rpc/signup_attempt') { assert.equal(tok, 'svc-token');
    const t = db.users.find((x) => x.email === body.p_email); if (!t || db.noticed.has(t.id)) return J({ notify: null });
    db.noticed.add(t.id); return J({ notify: { lang: db.profiles.get(t.id).lang } }); }
  if (p === '/rest/v1/rpc/my_export') { if (!active) return J({ code: '42501' }, 403);
    return J({ account: { id: me.id, email: me.email, name: db.profiles.get(me.id).name }, members: db.members.filter((m) => m.holder === me.id), links: [], history: [] }); }
  if (p === '/rest/v1/rpc/request_delete') { if (!active) return J({ code: '42501' }, 403);
    db.profiles.get(me.id).status = 'locked'; return J({ ok: true, restore_until: '2026-12-28T00:00:00Z' }); }
  if (p === '/rest/v1/rpc/daily_maintenance') { assert.equal(tok, 'svc-token');
    return J({ invites_ended: 1, overdue: db.overdue, auto_deleted: 1, archive_purged: 0, tell: [{ name: 'Gone', email: 'gone@example.com', lang: 'es' }] }); }
  return J({ error: 'unexpected ' + p }, 500);
}

function env(over = {}) {
  return {
    ALLOWED_ORIGINS: 'https://example.com', APP_ORIGIN: APP, SUPABASE_URL: SB,
    TURNSTILE_SECRET: 't', SUPABASE_PUBLISHABLE_KEY: 'pk', SERVICE_EMAIL: 'service@example.com', SERVICE_PASSWORD: 'x',
    SEND_EMAIL_HOOK_SECRET: HOOK_SECRET,
    FORM_LIMITER: { limit: async () => ({ success: true }) },
    AUTH_LIMITER: { limit: async () => ({ success: limits.auth }) },
    SIGNIN_LIMITER: { limit: async () => ({ success: limits.signin }) },
    JOBS: { send: async (j) => { jobs.push(j); } },
    ...over,
  };
}
const ctx = { waitUntil() {} };

beforeEach(() => {
  db = { users: [], profiles: new Map(), tokens: new Map(), refresh: new Map(), verify: new Map(), events: [], logouts: [],
    members: [], rpc: [], noticed: new Set(), overdue: 2 };
  calls = []; logs = []; jobs = []; turnstile = true; hibpDown = false; limits = { auth: true, signin: true };
  _resetTokenCache();
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url); calls.push({ url: u, init });
    if (u.includes('siteverify')) return Response.json({ success: turnstile, hostname: 'app.example.com' });
    if (u.startsWith('https://api.pwnedpasswords.com/range/')) {
      if (hibpDown) return new Response('down', { status: 503 });
      const prefix = u.split('/').pop();
      const leaked = createHash('sha1').update(LEAKED).digest('hex').toUpperCase();
      const lines = ['0000000000000000000000000000000000A:0'];
      if (leaked.startsWith(prefix)) lines.push(`${leaked.slice(5)}:24230`);
      return new Response(lines.join('\r\n'));
    }
    if (u.startsWith(SB)) return fakeSupabase(u, { ...init, headers: init.headers || {} });
    throw new Error('unexpected fetch ' + u);
  };
  realLog = console.log; console.log = (l) => logs.push(String(l));
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });

// --- request helpers: a tiny cookie jar, like a browser on app.example.com
function jar() { return new Map(); }
function keep(j, res) {
  for (const c of res.headers.getSetCookie()) {
    const [pair] = c.split(';'); const [n, v] = pair.split('=');
    if (/Max-Age=0/.test(c)) j.delete(n); else j.set(n, v);
  }
}
async function call(path, { method = 'POST', body, j, headers = {} } = {}) {
  const h = { origin: APP, 'sec-fetch-site': 'same-site', 'cf-connecting-ip': '203.0.113.9', ...headers };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (j && j.size) h.cookie = [...j].map(([k, v]) => `${k}=${v}`).join('; ');
  const res = await worker.fetch(new Request(`https://api.example.com${path}`, { method, headers: h,
    body: body === undefined ? undefined : (typeof body === 'string' ? body : JSON.stringify(body)) }), env(), ctx);
  if (j) keep(j, res);
  return res;
}
async function signedIn(email = 'ana@example.com') {
  addUser(email, GOOD); const j = jar();
  const r = await call('/auth/signin', { body: { email, password: GOOD, turnstile: 'x'.repeat(20) }, j });
  assert.equal(r.status, 200); return j;
}

// ---------- the door
test('only the app’s own pages may call: other origins, no origin and cross-site requests are refused', async () => {
  for (const headers of [{ origin: 'https://evil.example.com' }, { origin: '' }, { 'sec-fetch-site': 'cross-site' }]) {
    const r = await call('/auth/signin', { body: { email: 'a@b.co', password: 'x', turnstile: 'x' }, headers });
    assert.equal(r.status, 403);
  }
  const pre = await call('/auth/signin', { method: 'OPTIONS' });
  assert.equal(pre.status, 204);
  assert.equal(pre.headers.get('access-control-allow-origin'), APP);
  assert.equal(pre.headers.get('access-control-allow-credentials'), 'true');
  assert.equal((await call('/auth/signin', { body: 'not json' })).status, 400);
  assert.equal((await call('/auth/signin', { body: { email: 'a@b.co', password: 'x'.repeat(5000) } })).status, 413);
  assert.equal((await call('/auth/nothing', { body: {} })).status, 404);
});

// ---------- S9: passwords and bots
test('S9: sign-up refuses a leaked password; only 5 characters of its hash leave the Worker', async () => {
  const r = await call('/auth/signup', { body: { email: 'new@example.com', password: LEAKED, name: 'N', turnstile: 'x'.repeat(20) } });
  assert.equal(r.status, 400);
  assert.deepEqual(await r.json(), { error: 'password_leaked' });
  const hibp = calls.filter((c) => c.url.includes('pwnedpasswords'));
  assert.equal(hibp.length, 1);
  assert.match(hibp[0].url, /\/range\/[0-9A-F]{5}$/);
  assert.equal(hibp[0].init.headers['add-padding'], 'true');
  assert.ok(!calls.some((c) => String(c.init.body || '').includes(LEAKED) && !c.url.startsWith(SB)));
  assert.equal(db.users.length, 0);
});

test('S9: short passwords, no Turnstile, a burst of tries and an unreachable leak list are all refused', async () => {
  let r = await call('/auth/signup', { body: { email: 'new@example.com', password: 'short', name: 'N', turnstile: 'x'.repeat(20) } });
  assert.deepEqual(await r.json(), { error: 'password_length' });
  turnstile = false;
  r = await call('/auth/signup', { body: { email: 'new@example.com', password: GOOD, name: 'N', turnstile: 'x'.repeat(20) } });
  assert.equal(r.status, 403);
  turnstile = true; hibpDown = true;
  r = await call('/auth/signup', { body: { email: 'new@example.com', password: GOOD, name: 'N', turnstile: 'x'.repeat(20) } });
  assert.equal(r.status, 503);                      // fail closed: never skip the check
  hibpDown = false; limits.signin = false;
  addUser('ana@example.com', GOOD);
  r = await call('/auth/signin', { body: { email: 'ana@example.com', password: 'guess', turnstile: 'x'.repeat(20) } });
  assert.equal(r.status, 429);
  assert.equal(db.users.length, 1);
});

test('sign-up: a customer account with name and language; the same answer when the email is taken', async () => {
  const body = { email: 'New@Example.com', password: GOOD, name: ' Nia ', lang: 'es', turnstile: 'x'.repeat(20) };
  const a = await call('/auth/signup', { body });
  assert.deepEqual(await a.json(), { ok: true, check_email: true });
  assert.deepEqual(db.users[0].meta, { kind: 'customer', name: 'Nia', lang: 'es' });
  assert.equal(db.users[0].email, 'new@example.com');
  const b = await call('/auth/signup', { body });
  assert.deepEqual(await b.json(), { ok: true, check_email: true });          // no account enumeration
});

// ---------- S11: sessions
test('S11: the confirm link signs in with locked cookies; no token ever reaches the page', async () => {
  await call('/auth/signup', { body: { email: 'new@example.com', password: GOOD, name: 'Nia', turnstile: 'x'.repeat(20) } });
  const j = jar();
  const hash = [...db.verify.keys()][0];
  const r = await call('/auth/confirm', { body: { token_hash: hash, type: 'email' }, j });
  assert.equal(r.status, 200);
  const text = await r.text();
  assert.doesNotMatch(text, /h\.|r-/);
  const set = r.headers.getSetCookie();
  assert.equal(set.length, 2);
  for (const c of set) {
    assert.match(c, /^__Host-[sr]=/);
    for (const flag of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Path=/']) assert.ok(c.includes(flag), `${flag} in ${c.slice(0, 12)}`);
    assert.doesNotMatch(c, /Domain=/);
  }
  assert.match(set.find((c) => c.startsWith('__Host-r')), /Max-Age=1800/);   // 30 minutes idle
  assert.match(set.find((c) => c.startsWith('__Host-s')), /Max-Age=3600/);
  assert.equal((await call('/auth/confirm', { body: { token_hash: hash, type: 'email' } })).status, 400);   // single use
});

test('sign-in: wrong password and unconfirmed email; staff and service accounts can’t use the app', async () => {
  addUser('ana@example.com', GOOD);
  addUser('pending@example.com', GOOD, undefined, false);
  addUser('staff@example.com', GOOD, {});
  const t = 'x'.repeat(20);
  assert.deepEqual(await (await call('/auth/signin', { body: { email: 'ana@example.com', password: 'wrong one', turnstile: t } })).json(), { error: 'wrong_email_or_password' });
  assert.deepEqual(await (await call('/auth/signin', { body: { email: 'nobody@example.com', password: GOOD, turnstile: t } })).json(), { error: 'wrong_email_or_password' });
  assert.equal((await call('/auth/signin', { body: { email: 'pending@example.com', password: GOOD, turnstile: t } })).status, 403);
  const s = await call('/auth/signin', { body: { email: 'staff@example.com', password: GOOD, turnstile: t } });
  assert.equal(s.status, 401);
  assert.equal(s.headers.getSetCookie().length, 0);
  assert.deepEqual(db.logouts, ['local']);
});

test('S11: with 2-step on, the password alone does not sign in', async () => {
  const u = addUser('ana@example.com', GOOD);
  u.factors.push({ id: '11111111-2222-4333-8444-555555555555', factor_type: 'totp', status: 'verified' });
  const j = jar();
  const r = await call('/auth/signin', { body: { email: 'ana@example.com', password: GOOD, turnstile: 'x'.repeat(20) }, j });
  assert.deepEqual(await r.json(), { ok: true, mfa_required: true });
  assert.deepEqual([...j.keys()], ['__Host-mfa']);
  assert.equal((await call('/auth/me', { method: 'GET', j })).status, 401);
  assert.equal((await call('/auth/mfa/verify', { body: { code: '000000' }, j })).status, 401);
  assert.equal((await call('/auth/mfa/verify', { body: { code: '123456' }, j })).status, 200);
  assert.deepEqual([...j.keys()].sort(), ['__Host-r', '__Host-s']);
  const me = await (await call('/auth/me', { method: 'GET', j })).json();
  assert.equal(me.mfa, true);
});

test('my account: profile, history, 2-step state and a 1-hour token; an old access token is refreshed', async () => {
  const j = await signedIn();
  let me = await (await call('/auth/me', { method: 'GET', j })).json();
  assert.equal(me.name, 'Ana');
  assert.equal(me.email, 'ana@example.com');
  assert.equal(me.token_lifetime, 3600);
  assert.equal(me.mfa, false);
  j.delete('__Host-s');                                   // the access cookie ran out
  const r = await call('/auth/me', { method: 'GET', j });
  assert.equal(r.status, 200);
  assert.ok(j.has('__Host-s'));
  me = await (await call('/auth/me', { body: { name: 'Ana María', lang: 'es' }, j })).json();
  assert.equal(me.lang, 'es');
});

test('S11: idle 30 minutes (no refresh cookie) = signed out, and the cookies are cleared', async () => {
  const j = await signedIn();
  j.delete('__Host-r');
  const r = await call('/auth/me', { method: 'GET', j });
  assert.equal(r.status, 401);
  assert.equal(j.size, 0);
});

test('S11: sign-out ends the session at Supabase; the old refresh token can’t be reused', async () => {
  const j = await signedIn();
  const stolen = new Map(j);
  const r = await call('/auth/signout', { body: {}, j });
  assert.equal(r.status, 200);
  assert.equal(j.size, 0);
  assert.deepEqual(db.logouts, ['local']);
  stolen.delete('__Host-s');                              // force a refresh with the old refresh token
  assert.equal((await call('/auth/me', { method: 'GET', j: stolen })).status, 401);
});

// ---------- resets and changes
test('forgot password: the same answer for every address; Turnstile needed', async () => {
  addUser('ana@example.com', GOOD);
  const t = 'x'.repeat(20);
  assert.deepEqual(await (await call('/auth/password/forgot', { body: { email: 'ana@example.com', turnstile: t } })).json(), { ok: true });
  assert.deepEqual(await (await call('/auth/password/forgot', { body: { email: 'nobody@example.com', turnstile: t } })).json(), { ok: true });
  turnstile = false;
  assert.equal((await call('/auth/password/forgot', { body: { email: 'ana@example.com', turnstile: t } })).status, 403);
});

test('reset: the email link opens a 10-minute reset; the new password must pass the leak check; every session ends', async () => {
  const u = addUser('ana@example.com', GOOD);
  const other = await (async () => { const j = jar(); await call('/auth/signin', { body: { email: u.email, password: GOOD, turnstile: 'x'.repeat(20) }, j }); return j; })();
  await call('/auth/password/forgot', { body: { email: u.email, turnstile: 'x'.repeat(20) } });
  const j = jar();
  const c = await call('/auth/confirm', { body: { token_hash: [...db.verify.keys()][0], type: 'recovery' }, j });
  assert.deepEqual(await c.json(), { ok: true, reset: true });
  assert.deepEqual([...j.keys()], ['__Host-reset']);       // not a session
  assert.equal((await call('/auth/me', { method: 'GET', j })).status, 401);
  assert.deepEqual(await (await call('/auth/password/reset', { body: { password: LEAKED }, j })).json(), { error: 'password_leaked' });
  const r = await call('/auth/password/reset', { body: { password: 'a brand new long password' }, j });
  assert.deepEqual(await r.json(), { ok: true, sign_in: true });
  assert.equal(u.password, 'a brand new long password');
  assert.ok(db.logouts.includes('global'));
  assert.equal(j.size, 0);
  other.delete('__Host-s');
  assert.equal((await call('/auth/me', { method: 'GET', j: other })).status, 401);   // the other device is out
  assert.equal(jobs.length, 1);
  assert.equal(jobs[0].template, 'password_changed');
  assert.equal((await call('/auth/password/reset', { body: { password: GOOD } })).status, 400);   // no cookie
});

test('reset with 2-step on needs the code too', async () => {
  const u = addUser('ana@example.com', GOOD);
  u.factors.push({ id: '11111111-2222-4333-8444-555555555555', factor_type: 'totp', status: 'verified' });
  await call('/auth/password/forgot', { body: { email: u.email, turnstile: 'x'.repeat(20) } });
  const j = jar();
  await call('/auth/confirm', { body: { token_hash: [...db.verify.keys()][0], type: 'recovery' }, j });
  assert.deepEqual(await (await call('/auth/password/reset', { body: { password: 'a brand new long password' }, j })).json(), { error: 'mfa_required' });
  assert.equal((await call('/auth/password/reset', { body: { password: 'a brand new long password', code: '999999' }, j })).status, 401);
  assert.equal((await call('/auth/password/reset', { body: { password: 'a brand new long password', code: '123456' }, j })).status, 200);
});

test('change password: needs the current one; other devices are signed out; a notice email is queued', async () => {
  const j = await signedIn();
  assert.deepEqual(await (await call('/auth/password/change', { body: { current: 'wrong', password: 'another long password' }, j })).json(), { error: 'current_wrong' });
  const r = await call('/auth/password/change', { body: { current: GOOD, password: 'another long password' }, j });
  assert.equal(r.status, 200);
  assert.ok(db.logouts.includes('others'));
  assert.equal(jobs.at(-1).template, 'password_changed');
  assert.equal((await call('/auth/me', { method: 'GET', j })).status, 200);       // this device stays in
});

test('2-step: turn on with a QR code and a code; turn off needs a fresh code; notices are queued', async () => {
  const j = await signedIn();
  const e = await (await call('/auth/mfa/enroll', { body: {}, j })).json();
  assert.match(e.qr_code, /^data:image\/svg\+xml;charset=utf-8,%3C%3Fxml%20/);      // real Supabase sends plain SVG; the Worker wraps it
  assert.equal((await call('/auth/mfa/enroll/verify', { body: { factor_id: e.factor_id, code: '000000' }, j })).status, 401);
  assert.equal((await call('/auth/mfa/enroll/verify', { body: { factor_id: e.factor_id, code: '123456' }, j })).status, 200);
  assert.deepEqual(jobs.at(-1).data, { name: 'Ana', state: 'on' });
  assert.equal((await call('/auth/mfa/disable', { body: { code: '000000' }, j })).status, 401);
  assert.equal((await call('/auth/mfa/disable', { body: { code: '123456' }, j })).status, 200);
  assert.deepEqual(jobs.at(-1).data, { name: 'Ana', state: 'off' });
});

// ---------- history and logs
test('history: sign-in attempts are recorded with the user id or nothing, never the email', async () => {
  const j = await signedIn();
  await call('/auth/signin', { body: { email: 'ana@example.com', password: 'wrong', turnstile: 'x'.repeat(20) } });
  await call('/auth/signout', { body: {}, j });
  const ev = db.events.map((e) => `${e.p_event}:${e.p_ok}:${e.p_user ? 'user' : 'none'}`);
  assert.deepEqual(ev, ['signin:true:user', 'signin:false:none', 'signout:true:user']);
  assert.doesNotMatch(JSON.stringify(db.events), /@/);
});

test('logs hold no email, password, code or token', async () => {
  const j = await signedIn();
  await call('/auth/mfa/enroll', { body: {}, j });
  await call('/auth/password/change', { body: { current: GOOD, password: 'another long password' }, j });
  const all = logs.join('\n');
  assert.ok(logs.length >= 3);
  assert.doesNotMatch(all, /@|tractor|another long|h\.ey|r-|123456|SECRET/);
});

// ---------- the Send Email hook
function signed(body, { secret = HOOK_SECRET, ts = Math.floor(Date.now() / 1000) } = {}) {
  const raw = JSON.stringify(body);
  const key = Buffer.from(secret.replace(/^v1,whsec_/, ''), 'base64');
  const sig = createHmac('sha256', key).update(`msg_1.${ts}.${raw}`).digest('base64');
  return { raw, headers: { 'webhook-id': 'msg_1', 'webhook-timestamp': String(ts), 'webhook-signature': `v1,${sig}` } };
}
const hookBody = (type, meta = { kind: 'customer', name: 'Ana', lang: 'es' }) => ({
  user: { id: 'u1', email: 'ana@example.com', user_metadata: meta },
  email_data: { token_hash: 'fakefakefakefake', email_action_type: type, token: '123456', site_url: 'x', redirect_to: 'x' },
});
const hook = (raw, headers) => worker.fetch(new Request('https://api.example.com/hooks/send-email', { method: 'POST', headers, body: raw }), env(), ctx);

test('hook: a signed sign-up email becomes our own Spanish email with a link to the app', async () => {
  const { raw, headers } = signed(hookBody('signup'));
  const r = await hook(raw, headers);
  assert.equal(r.status, 200);
  assert.equal(jobs.length, 1);
  assert.deepEqual({ ...jobs[0], id: 'x' }, { id: 'x', type: 'email', to: 'ana@example.com', template: 'confirm_signup', lang: 'es',
    data: { name: 'Ana', link: `${APP}/auth/confirm?token_hash=fakefakefakefake&type=email` } });
  const rec = signed(hookBody('recovery', { kind: 'customer', name: 'Ana' }));
  await hook(rec.raw, rec.headers);
  assert.equal(jobs[1].template, 'reset_password');
  assert.match(jobs[1].data.link, /type=recovery$/);
  assert.equal(jobs[1].lang, 'en');
});

test('hook: wrong signature, wrong secret, old timestamp: refused, nothing queued', async () => {
  const good = signed(hookBody('signup'));
  assert.equal((await hook(good.raw.replace('Ana', 'Eve'), good.headers)).status, 401);
  const wrong = signed(hookBody('signup'), { secret: 'v1,whsec_' + Buffer.from('another-secret-another-secret!!!').toString('base64') });
  assert.equal((await hook(wrong.raw, wrong.headers)).status, 401);
  const old = signed(hookBody('signup'), { ts: Math.floor(Date.now() / 1000) - 600 });
  assert.equal((await hook(old.raw, old.headers)).status, 401);
  assert.equal((await hook(good.raw, {})).status, 401);
  assert.deepEqual(jobs, []);
  assert.equal(await verifyWebhook('', new Headers(good.headers), good.raw), false);
});

test('hook: no email for staff or service accounts; unused email types are refused', async () => {
  const svc = signed(hookBody('recovery', {}));
  assert.equal((await hook(svc.raw, svc.headers)).status, 200);
  const magic = signed(hookBody('magiclink'));
  assert.equal((await hook(magic.raw, magic.headers)).status, 400);
  assert.deepEqual(jobs, []);
  assert.doesNotMatch(logs.join('\n'), /@|fakefake/);
});

// ================================================================ step 7 (S8, S10)
const T = { turnstile: 'x'.repeat(20) };

test('taken email at sign-up: the page gets the usual answer; only the owner gets an email, once an hour', async () => {
  addUser('ana@example.com', GOOD, { kind: 'customer', name: 'Ana', lang: 'es' });
  const a = await call('/auth/signup', { body: { email: 'ana@example.com', password: GOOD, name: 'Someone', ...T } });
  const b = await call('/auth/signup', { body: { email: 'new@example.com', password: GOOD, name: 'New', ...T } });
  assert.equal(a.status, 200); assert.equal(b.status, 200);
  assert.deepEqual(await a.json(), await b.json());                        // nothing tells them apart
  const notice = jobs.filter((x) => x.template === 'signup_attempt');
  assert.equal(notice.length, 1); assert.equal(notice[0].to, 'ana@example.com'); assert.equal(notice[0].lang, 'es');
  assert.equal(notice[0].data.link, `${APP}/signin`);
  await call('/auth/signup', { body: { email: 'ana@example.com', password: GOOD, name: 'Again', ...T } });
  assert.equal(jobs.filter((x) => x.template === 'signup_attempt').length, 1, 'at most one an hour (the database decides)');
});

test('members: add with checks; S8: someone else\'s member can\'t be changed or removed', async () => {
  const j = await signedIn();
  for (const bad of [{ name: '' }, { name: 'Leo', email: 'not-an-email' }, { name: 'Leo', birth_year: 1800 }, { name: 'Leo', birth_year: '2015' }]) {
    assert.equal((await call('/auth/members/add', { body: bad, j })).status, 400, JSON.stringify(bad));
  }
  const r = await call('/auth/members/add', { body: { name: 'Leo', email: 'leo@example.com', birth_year: 2015 }, j });
  assert.equal(r.status, 200);
  const list = await (await call('/auth/members', { method: 'GET', j })).json();
  assert.equal(list.items.length, 1);
  const k = await signedIn('ben@example.com');
  assert.equal((await (await call('/auth/members', { method: 'GET', j: k })).json()).items.length, 0);
  assert.equal((await call('/auth/members/update', { body: { id: list.items[0].id, name: 'x' }, j: k })).status, 403);
  assert.equal((await call('/auth/members/remove', { body: { id: list.items[0].id }, j: k })).status, 403);
  assert.equal((await call('/auth/members', { method: 'GET' })).status, 401, 'signed out: nothing');
});

test('invites: "sent" with an email to a real account; "no_account" for a typo; the inviter comes from the session', async () => {
  const j = await signedIn();
  addUser('ben@example.com', GOOD, { kind: 'customer', name: 'Ben', lang: 'en' });
  const a = await call('/auth/links/invite', { body: { email: 'Ben@example.com', view: true }, j });
  const b = await call('/auth/links/invite', { body: { email: 'nobody@example.com', view: true }, j });
  assert.equal(a.status, 200); assert.deepEqual(await a.json(), { ok: true, sent: true });
  assert.equal(b.status, 404); assert.deepEqual(await b.json(), { error: 'no_account' });
  const sent = jobs.filter((x) => x.template === 'link_invite');
  assert.equal(sent.length, 1); assert.equal(sent[0].to, 'ben@example.com');
  assert.deepEqual(sent[0].data, { name: 'Ben', inviter: 'Ana', link: `${APP}/account` });
  assert.equal(db.rpc.find((x) => x.fn === 'link_invite').body.p_user, db.users[0].id, 'p_user is the signed-in customer, never from the page');
  assert.equal((await call('/auth/links/invite', { body: { email: 'ben@example.com' }, j })).status, 400, 'an invite must allow something');
  assert.equal((await call('/auth/links/invite', { body: { email: 'ben@example.com', view: 'yes' }, j })).status, 400);
  assert.equal((await call('/auth/links/respond', { body: { id: 'nope', accept: true }, j })).status, 400);
  assert.equal((await call('/auth/links/end', { body: { id: '33333333-0000-4000-8000-000000000000' }, j })).status, 404);
});

test('S10 download: needs the password (and the 2-step code when on); nothing is stored or emailed', async () => {
  const j = await signedIn();
  assert.equal((await call('/auth/export', { body: {}, j })).status, 401);
  assert.equal((await call('/auth/export', { body: { password: 'wrong password!!' }, j })).status, 401);
  const r = await call('/auth/export', { body: { password: GOOD }, j });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).account.email, 'ana@example.com');
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal(jobs.length, 0, 'nothing emailed');
  db.users[0].factors.push({ id: '11111111-2222-4333-8444-555555555555', factor_type: 'totp', status: 'verified' });
  assert.equal((await (await call('/auth/export', { body: { password: GOOD }, j })).json()).error, 'mfa_required');
  assert.equal((await call('/auth/export', { body: { password: GOOD, code: '000000' }, j })).status, 401);
  assert.equal((await call('/auth/export', { body: { password: GOOD, code: '123456' }, j })).status, 200);
});

test('S10 delete: locked at once, every session ends, the customer gets the "admin is checking" email; a locked account can\'t sign in', async () => {
  const j = await signedIn();
  assert.equal((await call('/auth/delete', { body: { password: 'wrong password!!' }, j })).status, 401);
  assert.equal(db.profiles.get(db.users[0].id).status || 'active', 'active', 'a wrong password changes nothing');
  const r = await call('/auth/delete', { body: { password: GOOD }, j });
  assert.equal(r.status, 200);
  assert.equal((await r.json()).locked, true);
  assert.equal(db.profiles.get(db.users[0].id).status, 'locked');
  assert.ok(db.logouts.includes('global'), 'every session everywhere ends');
  assert.equal(j.size, 0, 'the cookies are cleared');
  const mail = jobs.find((x) => x.template === 'delete_requested');
  assert.equal(mail.to, 'ana@example.com');
  const again = await call('/auth/signin', { body: { email: 'ana@example.com', password: GOOD, ...T }, j: jar() });
  assert.equal(again.status, 403);
  assert.equal((await again.json()).error, 'account_locked');
  assert.equal(again.headers.getSetCookie().filter((c) => !/Max-Age=0/.test(c)).length, 0, 'no session for a locked account');
});

test('daily run: tells customers deleted after 30 days, reminds the owner with counts only', async () => {
  await worker.scheduled({}, env(), ctx);
  const del = jobs.find((x) => x.template === 'account_deleted');
  assert.equal(del.to, 'gone@example.com'); assert.equal(del.lang, 'es');
  const own = jobs.find((x) => x.type === 'owner_email');
  assert.equal(own.template, 'owner_delete_reminder'); assert.deepEqual(own.data, { count: 2 });
  assert.equal(own.to, undefined, 'the owner address is the jobs Worker\'s secret, never here');
  assert.ok(logs.every((l) => !/gone@example|Gone/.test(l)), 'logs hold counts only');
  db.overdue = 0; jobs = [];
  await worker.scheduled({}, env(), ctx);
  assert.equal(jobs.filter((x) => x.type === 'owner_email').length, 0, 'no reminder when nothing waits');
});

test('step 7 logs hold no email, name or member details', async () => {
  const j = await signedIn();
  await call('/auth/members/add', { body: { name: 'Leo Secret', email: 'leo@example.com', birth_year: 2015 }, j });
  await call('/auth/links/invite', { body: { email: 'friend@example.com', view: true }, j });   // no account: logged as a reason only
  await call('/auth/export', { body: { password: GOOD }, j });
  assert.ok(logs.every((l) => !/leo|Leo|friend@|ana@|Secret/.test(l)), logs.join('\n'));
});
