// The admin kit's only way into the database: the Data API, signed in as its own service
// account (admin-kit@...), whose token carries ONE role: app_admin. That role can run the
// api.admin_* functions and nothing else: no tables, no AI tools, no other functions.
// Every function gets p_actor = the Access-verified email, and the database checks that
// person is an active owner or admin before doing anything.
// Settings: SUPABASE_URL (var), SUPABASE_PUBLISHABLE_KEY, ADMIN_EMAIL, ADMIN_PASSWORD, DOOR_KEY (Worker secrets).

import { doorHeaders, signInHeaders } from '../../../shared/door.js';

let cache = { token: null, expires: 0 };
export function _resetTokenCache() { cache = { token: null, expires: 0 }; }

async function adminToken(env) {
  const now = Date.now();
  if (cache.token && now < cache.expires - 60_000) return cache.token;
  const r = await fetch(`${env.SUPABASE_URL}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, 'content-type': 'application/json', ...(await signInHeaders(env)) },
    body: JSON.stringify({ email: env.ADMIN_EMAIL, password: env.ADMIN_PASSWORD }),
  });
  if (!r.ok) throw new Error(`admin sign-in failed (${r.status})`);
  const j = await r.json();
  cache = { token: j.access_token, expires: now + (Number(j.expires_in) || 3600) * 1000 };
  return cache.token;
}

// Database error codes our admin functions use, and the HTTP status the page gets.
const STATUS = { 42501: 403, P0002: 404, 22023: 400, 23505: 409, 23514: 400, 23503: 400, '22P02': 400 };
// Friendlier words for the database's own constraint messages (our functions' messages pass as they are).
const PLAIN = {
  23505: 'that already exists',
  23514: 'a value is not in the allowed format',
  23503: 'that role or table does not exist',
  '22P02': 'a value is not in the allowed format',
};

/**
 * Call one api.admin_* function. Returns { ok: true, data } or { ok: false, status, message }.
 * `message` is only ever one of our own database messages or a fixed phrase: never anything else.
 */
export async function adminCall(env, fn, body) {
  const token = await adminToken(env);
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    headers: {
      apikey: env.SUPABASE_PUBLISHABLE_KEY,
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      ...doorHeaders(env),
    },
    body: JSON.stringify(body),
  });
  const j = await r.json().catch(() => null);
  if (r.ok) return { ok: true, data: j };
  const code = j && typeof j.code === 'string' ? j.code : '';
  const status = STATUS[code];
  if (!status) return { ok: false, status: 502, message: 'the database could not do this' };
  const message = PLAIN[code] || (typeof j.message === 'string' ? j.message.slice(0, 200) : 'refused');
  return { ok: false, status, message };
}
