// Sign-in through Cloudflare Access (an "Access for SaaS" OIDC application), Phase 7.
// Access shows the sign-in page (GitHub, Google or a one-time email code) and applies its
// policies: owner and admin must use GitHub or Google; everyone must be in an Access staff group.
// This file only proves WHO signed in: it checks Access's signed ID token and returns the email.
// WHAT that person may do is decided by the database (their roles), on every tool call.
// Settings: ACCESS_OIDC_BASE (var, from shell.local.json via scripts/deploy.mjs):
//   https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client-id>
// ACCESS_CLIENT_SECRET (Worker secret).

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export function newVerifier() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));   // 43 characters, as PKCE asks
}

export async function challengeFor(verifier) {
  return b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
}

/** The OIDC address of the Access application and its client id (the last part of the address). */
export function accessConfig(env) {
  const base = String(env.ACCESS_OIDC_BASE || '').trim().replace(/\/+$/, '');
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com\/cdn-cgi\/access\/sso\/oidc\/[A-Za-z0-9]+$/.test(base)) {
    throw new Error('ACCESS_OIDC_BASE is not set');
  }
  return { base, clientId: base.split('/').pop() };
}

/** Where to send the person to sign in. PKCE (S256), a state and a nonce, nothing else. */
export function accessAuthorizeUrl(env, { state, challenge, nonce, callbackUrl }) {
  const { base, clientId } = accessConfig(env);
  const u = new URL(`${base}/authorization`);
  u.searchParams.set('client_id', clientId);
  u.searchParams.set('redirect_uri', callbackUrl);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('scope', 'openid email');   // who you are; no groups, no profile data
  u.searchParams.set('state', state);
  u.searchParams.set('nonce', nonce);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  return u.toString();
}

// Access's signing keys, kept for 10 minutes per Worker instance (keys rotate rarely).
let keyCache = { base: null, at: 0, keys: [] };
export function _resetKeyCache() { keyCache = { base: null, at: 0, keys: [] }; }

async function signingKeys(base, fresh) {
  if (!fresh && keyCache.base === base && Date.now() - keyCache.at < 600_000) return keyCache.keys;
  const r = await fetch(`${base}/jwks`);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !Array.isArray(j.keys)) throw new Error('access_keys_unavailable');
  keyCache = { base, at: Date.now(), keys: j.keys };
  return j.keys;
}

/**
 * Check Access's ID token and return its claims, or throw with a short reason (no data in it).
 * Checks: RS256 signature by one of Access's keys, issuer, audience (our client id), not expired,
 * nonce (when present), and an email.
 */
export async function verifyIdToken(env, jwt, { nonce, now = Date.now() } = {}) {
  const { base, clientId } = accessConfig(env);
  const parts = String(jwt || '').split('.');
  if (parts.length !== 3) throw new Error('id_token_shape');
  let header, claims;
  try {
    header = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(fromB64url(parts[1])));
  } catch { throw new Error('id_token_shape'); }
  if (header.alg !== 'RS256') throw new Error('id_token_alg');   // never "none", never a shared secret

  const verifyWith = async (keys) => {
    const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'RSA');
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  };
  let ok = await verifyWith(await signingKeys(base, false));
  if (ok === null) ok = await verifyWith(await signingKeys(base, true));   // a new key: fetch once more
  if (!ok) throw new Error('id_token_signature');

  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== base) throw new Error('id_token_iss');
  if (!aud.includes(clientId)) throw new Error('id_token_aud');
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= now) throw new Error('id_token_expired');
  if (typeof claims.iat === 'number' && claims.iat * 1000 > now + 60_000) throw new Error('id_token_future');
  if (claims.nonce !== undefined && claims.nonce !== nonce) throw new Error('id_token_nonce');
  if (typeof claims.email !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(claims.email)) throw new Error('id_token_email');
  return claims;
}

/** Exchange Access's code for its ID token (PKCE), check it, and return the email, lower-case. */
export async function accessEmail(env, { code, verifier, nonce, callbackUrl }) {
  const { base, clientId } = accessConfig(env);
  const t = await fetch(`${base}/token`, {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code', code, redirect_uri: callbackUrl,
      client_id: clientId, client_secret: String(env.ACCESS_CLIENT_SECRET || ''), code_verifier: verifier,
    }),
  });
  const tj = await t.json().catch(() => ({}));
  if (!t.ok || typeof tj.id_token !== 'string') throw new Error('access_token_exchange_failed');
  const claims = await verifyIdToken(env, tj.id_token, { nonce });
  return claims.email.trim().toLowerCase();
}
