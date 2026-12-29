// App Worker (generic app shell, Phase 7 step 6): the customer pages on app.<domain>.
// It serves only its own small files (sign up, sign in, 2-step, reset password, my account; EN/ES)
// and one tiny /config.json. It holds no secret and never talks to the database: the pages call the
// API Worker, which keeps the session in locked cookies the pages can't read (S11).
// Strict headers on everything:
//  - scripts only from this site and Cloudflare's Turnstile (the one outside script, for bot checks);
//  - the pages may only talk to this site and the API; no framing; no referrer (reset links carry a
//    one-time token in the address, which must never leak to another site);
//  - images only from this site and data: (the 2-step QR code is a data: image from the API).
// Settings: API_ORIGIN, TURNSTILE_SITE_KEY, SUPPORT_EMAIL (vars, from shell.local.json via scripts/deploy.mjs). ASSETS.
// Phase 8: PAYMENTS ("true" only when the app turns payments on) shows the payments card; /pay and /pay/done are
// where Stripe sends people back. The pages leave only for Stripe's own pages (checked in app.js).

export function csp(env) {
  return ["default-src 'none'", "script-src 'self' https://challenges.cloudflare.com", 'frame-src https://challenges.cloudflare.com',
    "style-src 'self'", "img-src 'self' data:", `connect-src 'self' ${env.API_ORIGIN}`, "form-action 'none'",
    "frame-ancestors 'none'", "base-uri 'none'"].join('; ');
}
const COMMON = {
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-opener-policy': 'same-origin',
  'strict-transport-security': 'max-age=15552000; includeSubDomains',
};
const PAGES = new Set(['/', '/signin', '/signup', '/forgot', '/account', '/auth/confirm', '/pay', '/pay/done']);

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const headers = { ...COMMON, 'content-security-policy': csp(env) };
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response('method not allowed', { status: 405, headers: { ...headers, allow: 'GET, HEAD', 'cache-control': 'no-store' } });
    }
    if (url.pathname === '/config.json') {
      return new Response(JSON.stringify({ api: env.API_ORIGIN, turnstile: env.TURNSTILE_SITE_KEY, support: env.SUPPORT_EMAIL || null,
        payments: env.PAYMENTS === 'true' }), {
        headers: { ...headers, 'content-type': 'application/json', 'cache-control': 'no-store' } });
    }
    // Every page is the same small file; the script shows the right view. Ask the file host for "/"
    // (it serves index.html there): asking for "/index.html" gets a redirect to "/", which would loop.
    const asset = PAGES.has(url.pathname) ? new Request(new URL('/', url), request) : request;
    const file = await env.ASSETS.fetch(asset);
    const res = new Response(file.body, file);
    for (const [k, v] of Object.entries(headers)) res.headers.set(k, v);
    res.headers.set('cache-control', PAGES.has(url.pathname) || url.pathname === '/index.html' ? 'no-store' : 'public, max-age=300');
    return res;
  },
};
