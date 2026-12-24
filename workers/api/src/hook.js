// Supabase Auth "Send Email" hook (step 6). Instead of sending its own emails, Supabase calls
//   POST https://api.<domain>/hooks/send-email
// and this code puts our own email (English or Spanish, links to the app's own address) on the
// jobs queue. The jobs Worker sends it through Resend.
// The request is signed by Supabase (Standard Webhooks): wrong or old signatures are refused.
// Only customers get emails: a reset asked for a staff or service account address is dropped.
// Logs: never the address, the token or the link.

const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

/** Standard Webhooks check: HMAC-SHA256 over "id.timestamp.body", timestamp within 5 minutes. */
export async function verifyWebhook(secret, headers, body, now = Date.now()) {
  const id = headers.get('webhook-id') || '';
  const ts = headers.get('webhook-timestamp') || '';
  const sigs = (headers.get('webhook-signature') || '').split(' ');
  if (!id || !/^\d{9,11}$/.test(ts) || !sigs[0]) return false;
  if (Math.abs(now / 1000 - Number(ts)) > 300) return false;                 // replay window: 5 minutes
  const raw = String(secret || '').replace(/^v1,/, '').replace(/^whsec_/, '');
  if (!raw) return false;
  let keyBytes;
  try { keyBytes = fromB64(raw); } catch { return false; }
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const expected = b64(await crypto.subtle.sign('HMAC', key, enc.encode(`${id}.${ts}.${body}`)));
  // constant-time compare against each "v1,<signature>" given
  return sigs.some((s) => {
    const v = s.startsWith('v1,') ? s.slice(3) : '';
    if (v.length !== expected.length) return false;
    let diff = 0;
    for (let i = 0; i < v.length; i++) diff |= v.charCodeAt(i) ^ expected.charCodeAt(i);
    return diff === 0;
  });
}

// Which Supabase email becomes which of our templates, and which "type" the confirm page passes back.
const KINDS = {
  signup: { template: 'confirm_signup', type: 'email' },
  recovery: { template: 'reset_password', type: 'recovery' },
};

const hookError = (status, message) => new Response(JSON.stringify({ error: { http_code: status, message } }), {
  status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});

export async function sendEmailHook(request, env, log) {
  if (request.method !== 'POST') { log(405, 'hook_method'); return hookError(405, 'method not allowed'); }
  const body = await request.text();
  if (body.length > 20000) { log(413, 'hook_too_large'); return hookError(413, 'too large'); }
  if (!(await verifyWebhook(env.SEND_EMAIL_HOOK_SECRET, request.headers, body))) {
    log(401, 'hook_signature'); return hookError(401, 'bad signature');
  }
  let p;
  try { p = JSON.parse(body); } catch { log(400, 'hook_json'); return hookError(400, 'bad request'); }
  const user = p && p.user;
  const data = p && p.email_data;
  const kind = data && KINDS[data.email_action_type];
  if (!user || !data) { log(400, 'hook_shape'); return hookError(400, 'bad request'); }
  if (!kind) { log(400, 'hook_unsupported'); return hookError(400, 'this email type is not used'); }
  const meta = user.user_metadata || {};
  if (meta.kind !== 'customer') { log(200, 'hook_skipped_not_customer'); return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } }); }
  const token = String(data.token_hash || '');
  if (!/^[A-Za-z0-9_-]{8,256}$/.test(token) || typeof user.email !== 'string') { log(400, 'hook_fields'); return hookError(400, 'bad request'); }
  const link = `${env.APP_ORIGIN}/auth/confirm?token_hash=${encodeURIComponent(token)}&type=${kind.type}`;
  await env.JOBS.send({
    id: crypto.randomUUID(), type: 'email', to: user.email, template: kind.template,
    lang: meta.lang === 'es' ? 'es' : 'en',
    data: { name: typeof meta.name === 'string' && meta.name.trim() ? meta.name.trim().slice(0, 100) : (meta.lang === 'es' ? 'cliente' : 'there'), link },
  });
  log(200, `hook_${data.email_action_type}`);
  return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
}
