// The consent page and small error pages. Everything that came from the client (its name,
// its redirect address) is escaped: an attacker chooses those values at registration.

export const PAGE_HEADERS = {
  'content-type': 'text/html; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'x-frame-options': 'DENY',
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-resource-policy': 'same-origin',
  'strict-transport-security': 'max-age=15552000; includeSubDomains',   // HTTPS only, 6 months
  // No scripts at all; only this one inline style (allowed by its exact hash; a test recomputes it); the form may post only back to this server.
  'content-security-policy': "default-src 'none'; style-src 'sha256-U0oNy4ALP3Fh/g3o1cx7Hjb/fVOaBEBy9uq9xkubwk4='; form-action 'self' https://*.cloudflareaccess.com https://claude.ai https://claude.com; frame-ancestors 'none'; base-uri 'none'",
};

export const escape = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

export const STYLE = 'body{font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;color:#222}'
  + 'h1{font-size:1.3rem}.box{border:1px solid #ddd;border-radius:8px;padding:.8rem 1rem;margin:1rem 0}'
  + 'button{font:inherit;padding:.5rem 1.2rem;margin-right:.5rem;border-radius:6px;border:1px solid #999;cursor:pointer}'
  + '.ok{background:#1f6feb;color:#fff;border-color:#1f6feb}.warn{color:#9a6700}';

/** `access` is 'full' (/mcp) or 'read' (/mcp-read). */
export function consentPage(details, handle, access) {
  const what = access === 'read'
    ? 'read tools only (describe and query). It cannot change anything.'
    : 'all six tools: describe and query, and add, edit, delete and undo (each write still needs your approval in Claude).';
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Allow ${escape(details.clientName)}?</title><style>${STYLE}</style>
<h1>Allow <strong>${escape(details.clientName)}</strong> to use your AI tools?</h1>
<div class="box">Access: ${escape(what)}</div>
<div class="box">Access will be sent to <strong>${escape(details.redirectHost)}</strong>.
${details.clientDomain ? `Published by <strong>${escape(details.clientDomain)}</strong>.` : 'This app registered itself; its name is not verified.'}</div>
${details.redirectIsLoopback ? '<p class="warn"><strong>This sends access to an app on your computer.</strong> Continue only if you just started it.</p>' : ''}
<p>Next you sign in with Cloudflare Access (GitHub, Google or an email code). Only active staff get in, and you see only what your role allows.</p>
<form method="post">
<input type="hidden" name="handle" value="${escape(handle)}">
<button class="ok" name="decision" value="approve">Allow and sign in</button>
<button name="decision" value="deny">Deny</button>
</form></html>`;
}

export function messagePage(status, title, text) {
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8"><title>${escape(title)}</title><style>${STYLE}</style>
<h1>${escape(title)}</h1><p>${escape(text)}</p></html>`, { status, headers: PAGE_HEADERS });
}
