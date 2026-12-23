// Who is using the admin kit? Cloudflare Access (a self-hosted application on admin.<domain>,
// owner and admin only, GitHub or Google) signs every request it lets through and puts the
// signed token in the Cf-Access-Jwt-Assertion header. This file checks that token, so the
// Worker never trusts a request that did not come through Access (defence in depth: even if
// the Access app were deleted or misconfigured, nobody would get in).
// WHAT the person may do is decided by the database (owner/admin rules), on every call.
// Settings (vars, from shell.local.json via scripts/deploy.mjs):
//   ACCESS_TEAM  https://<team>.cloudflareaccess.com   (the token's issuer)
//   ACCESS_AUD   the Access application's AUD tag      (the token's audience)

const fromB64url = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

export function accessConfig(env) {
  const team = String(env.ACCESS_TEAM || '').trim().replace(/\/+$/, '');
  const aud = String(env.ACCESS_AUD || '').trim();
  if (!/^https:\/\/[a-z0-9-]+\.cloudflareaccess\.com$/.test(team)) throw new Error('ACCESS_TEAM is not set');
  if (!/^[0-9a-f]{64}$/.test(aud)) throw new Error('ACCESS_AUD is not set');
  return { team, aud };
}

// Access's signing keys, kept for 10 minutes per Worker instance (keys rotate rarely).
let keyCache = { team: null, at: 0, keys: [] };
export function _resetKeyCache() { keyCache = { team: null, at: 0, keys: [] }; }

async function signingKeys(team, fresh) {
  if (!fresh && keyCache.team === team && Date.now() - keyCache.at < 600_000) return keyCache.keys;
  const r = await fetch(`${team}/cdn-cgi/access/certs`);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !Array.isArray(j.keys)) throw new Error('access_keys_unavailable');
  keyCache = { team, at: Date.now(), keys: j.keys };
  return j.keys;
}

/**
 * The email of the person Access signed in, lower-case, or throw with a short reason (no data in it).
 * Checks: RS256 signature by one of Access's keys, issuer (our team), audience (this app's AUD tag,
 * so a token for another Access app is refused), not expired, not from the future, an email.
 */
export async function accessUser(env, request, { now = Date.now() } = {}) {
  const { team, aud } = accessConfig(env);
  const jwt = request.headers.get('cf-access-jwt-assertion') || '';
  const parts = jwt.split('.');
  if (parts.length !== 3) throw new Error('no_access_token');
  let header, claims;
  try {
    header = JSON.parse(new TextDecoder().decode(fromB64url(parts[0])));
    claims = JSON.parse(new TextDecoder().decode(fromB64url(parts[1])));
  } catch { throw new Error('token_shape'); }
  if (header.alg !== 'RS256') throw new Error('token_alg');   // never "none", never a shared secret

  const verifyWith = async (keys) => {
    const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'RSA');
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', { kty: 'RSA', n: jwk.n, e: jwk.e, alg: 'RS256', ext: true },
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    return crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, fromB64url(parts[2]),
      new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
  };
  let ok = await verifyWith(await signingKeys(team, false));
  if (ok === null) ok = await verifyWith(await signingKeys(team, true));   // a new key: fetch once more
  if (!ok) throw new Error('token_signature');

  const auds = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (claims.iss !== team) throw new Error('token_iss');
  if (!auds.includes(aud)) throw new Error('token_aud');
  if (typeof claims.exp !== 'number' || claims.exp * 1000 <= now) throw new Error('token_expired');
  if (typeof claims.nbf === 'number' && claims.nbf * 1000 > now + 60_000) throw new Error('token_future');
  if (typeof claims.iat === 'number' && claims.iat * 1000 > now + 60_000) throw new Error('token_future');
  if (typeof claims.email !== 'string' || !/^[^@\s]+@[^@\s]+$/.test(claims.email)) throw new Error('token_email');
  return claims.email.trim().toLowerCase();
}
