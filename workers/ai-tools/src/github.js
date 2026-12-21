// GitHub sign-in: only proves WHO you are. The server asks GitHub for no permissions
// (empty scope = public profile only), uses GitHub's token once to read your numeric
// user id, and then forgets it. Settings: GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET (Worker secrets),
// ALLOWED_GITHUB_ID (var, from shell.local.json).

const b64url = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function newVerifier() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));   // 43 characters, as PKCE asks
}

export async function challengeFor(verifier) {
  return b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)));
}

export function githubAuthorizeUrl(env, { state, challenge, callbackUrl }) {
  const u = new URL('https://github.com/login/oauth/authorize');
  u.searchParams.set('client_id', env.GITHUB_CLIENT_ID);
  u.searchParams.set('redirect_uri', callbackUrl);
  u.searchParams.set('state', state);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  u.searchParams.set('allow_signup', 'false');
  return u.toString();
}

/** Exchange GitHub's code for a token, read the user's id, return it as a string (or throw). */
export async function githubUserId(env, { code, verifier, callbackUrl }) {
  const t = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { accept: 'application/json', 'content-type': 'application/json' },
    body: JSON.stringify({
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code, redirect_uri: callbackUrl, code_verifier: verifier,
    }),
  });
  const tj = await t.json().catch(() => ({}));
  if (!t.ok || typeof tj.access_token !== 'string') throw new Error('github_token_exchange_failed');
  const u = await fetch('https://api.github.com/user', {
    headers: {
      authorization: `Bearer ${tj.access_token}`,
      accept: 'application/vnd.github+json',
      'user-agent': 'app-shell-ai-tools',     // GitHub's API requires one
    },
  });
  const uj = await u.json().catch(() => ({}));
  if (!u.ok || (typeof uj.id !== 'number' && typeof uj.id !== 'string')) throw new Error('github_user_failed');
  return String(uj.id);
}

/** True only for the one GitHub account allowed in. Compared as exact strings of digits. */
export function isAllowedUser(env, githubId) {
  const allowed = String(env.ALLOWED_GITHUB_ID || '').trim();
  return /^\d+$/.test(allowed) && String(githubId) === allowed;
}
