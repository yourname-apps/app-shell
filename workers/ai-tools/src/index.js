// AI tools server (generic app shell, Phase 4, checklist row C3).
// One Worker on tools.<your domain> that is both:
//   - the OAuth authorization server Claude signs in through (Cloudflare's Workers OAuth Provider), and
//   - two MCP addresses:  /mcp       all six tools (describe, query, add, edit, delete, undo)
//                         /mcp-read  read tools only (describe, query), for scheduled tasks
// Sign-in: Claude registers itself (only Claude's callback addresses are accepted), you approve on
// the consent page, then you sign in with GitHub. Only ONE GitHub account (ALLOWED_GITHUB_ID) gets a token.
// A token for /mcp-read can't be used on /mcp: each address is its own OAuth resource.
// Each tool call: rate limit per person -> the tool's database function (with a one-role token) -> call log.
// Settings (never in the code):
//   PUBLIC_URL, ALLOWED_GITHUB_ID, SUPABASE_URL (vars, from shell.local.json via scripts/deploy.mjs)
//   GITHUB_CLIENT_ID, GITHUB_CLIENT_SECRET, SUPABASE_PUBLISHABLE_KEY,
//   READER_EMAIL, READER_PASSWORD, WRITER_EMAIL, WRITER_PASSWORD (Worker secrets)
//   OAUTH_KV (key-value store for sign-in records), TOOLS_LIMITER (rate-limit binding)
// Worker logs carry only a request id, the path, the status and a short reason: never data.

import {
  OAuthAuthorizationServer, OAuthResourceServer, AuthorizationError, CimdFetchError, authorizationErrorRedirect,
} from '@cloudflare/workers-oauth-provider';
import { handleMcp } from './mcp.js';
import { TOOLS, READ_TOOLS, ALL_TOOLS, callTool, logCall } from './tools.js';
import { newVerifier, challengeFor, githubAuthorizeUrl, githubUserId, isAllowedUser } from './github.js';
import { PAGE_HEADERS, consentPage, messagePage } from './pages.js';

export const CLAUDE_CALLBACKS = [
  'https://claude.ai/api/mcp/auth_callback',
  'https://claude.com/api/mcp/auth_callback',
];

const API_HEADERS = {
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
  'permissions-policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
  'cross-origin-resource-policy': 'same-origin',
  'strict-transport-security': 'max-age=15552000; includeSubDomains',   // HTTPS only, 6 months
};

/** Only Claude may register as a client: every redirect address must be one of Claude's callbacks. */
export function registrationPolicy({ clientMetadata }) {
  const uris = clientMetadata && clientMetadata.redirect_uris;
  if (!Array.isArray(uris) || uris.length === 0 || !uris.every((u) => CLAUDE_CALLBACKS.includes(u))) {
    return { code: 'access_denied', description: 'Only Claude may connect to this server.', status: 403 };
  }
  return undefined;
}

// Built once per Worker instance, for this deployment's own address.
let built = null;
function servers(env) {
  const base = String(env.PUBLIC_URL || '').replace(/\/+$/, '');
  if (built && built.base === base) return built;
  if (!/^https:\/\/[a-z0-9.-]+$/.test(base)) throw new Error('PUBLIC_URL is not set');
  const full = `${base}/mcp`;
  const read = `${base}/mcp-read`;
  const as = new OAuthAuthorizationServer({
    issuer: base,
    resources: [full, read],
    clientRegistrationEndpoint: `${base}/oauth/register`,
    clientRegistrationCallback: registrationPolicy,
    accessTokenTTL: 3600,               // 1 hour
    refreshTokenTTL: 14 * 24 * 3600,    // sign in again at least every 14 days (checklist row L2)
  });
  const validate = (env2) => (resource, token) => as.validateToken(resource, token, env2);
  const mk = (resource, access) => new OAuthResourceServer({
    resourceMetadata: { resource, authorization_servers: [base], resource_name: access === 'read' ? 'AI tools (read only)' : 'AI tools' },
    validateToken: validate,
    handler: { fetch: (request, env2, ctx) => toolsHandler(request, env2, ctx, access) },
  });
  built = { base, as, full: mk(full, 'full'), read: mk(read, 'read') };
  return built;
}

// ---------------------------------------------------------------- the MCP addresses
async function toolsHandler(request, env, ctx, access) {
  const rid = crypto.randomUUID();
  const actor = String(ctx.props && ctx.props.githubId || '');
  const headers = { ...API_HEADERS, 'x-request-id': rid };
  const log = (status, reason) => console.log(JSON.stringify({ rid, path: new URL(request.url).pathname, status, reason }));

  // Second check, after the sign-in check: the token must still belong to the one allowed account.
  if (!isAllowedUser(env, actor)) {
    log(403, 'not_allowed_user');
    return new Response(JSON.stringify({ error: 'forbidden' }), { status: 403, headers: { ...headers, 'content-type': 'application/json' } });
  }
  const { success } = await env.TOOLS_LIMITER.limit({ key: actor });
  if (!success) {
    log(429, 'rate_limit');
    return new Response(JSON.stringify({ error: 'too_many_requests' }), { status: 429, headers: { ...headers, 'content-type': 'application/json', 'retry-after': '60' } });
  }
  const allowed = access === 'read' ? READ_TOOLS : ALL_TOOLS;
  const res = await handleMcp(request, {
    name: access === 'read' ? 'app-shell AI tools (read only)' : 'app-shell AI tools',
    version: '1.0.0',
    instructions: 'Call describe first to see which tables and columns you may use. '
      + 'Writes (add, edit, delete) return an undo_id; undo reverses one of them.',
    tools: allowed.map((n) => TOOLS[n].def),
    callTool: (name, args) => callTool(env, { name, args, actor, allowed, waitUntil: (p) => ctx.waitUntil(p) }),
  }, headers);
  log(res.status, 'mcp');
  return res;
}

// ---------------------------------------------------------------- /authorize: consent, then GitHub
async function authorize(request, env, s) {
  const oauth = s.as.getOAuthApi(env);
  if (request.method === 'GET') {
    const authReq = await oauth.parseAuthRequest(request);
    const details = await oauth.describeConsent(authReq);
    const consent = await oauth.beginConsent(authReq);
    const headers = new Headers(consent.headers);                 // binding cookie, no framing, no caching
    for (const [k, v] of Object.entries(PAGE_HEADERS)) headers.set(k, v);
    const access = authReq.resource === `${s.base}/mcp-read` ? 'read' : 'full';
    return new Response(consentPage(details, consent.handle, access), { headers });
  }
  if (request.method === 'POST') {
    const form = await request.formData();
    const handle = String(form.get('handle') || '');
    if (form.get('decision') !== 'approve') {
      const denied = await oauth.denyConsent(request, handle);
      denied.headers.set('location', denied.redirectTo);
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const approved = await oauth.approveConsent(request, handle);
    const verifier = newVerifier();
    const { state, headers } = await oauth.beginUpstream(approved.request, { data: { verifier }, headers: approved.headers });
    headers.set('location', githubAuthorizeUrl(env, { state, challenge: await challengeFor(verifier), callbackUrl: `${s.base}/callback` }));
    return new Response(null, { status: 302, headers });
  }
  return new Response(null, { status: 405, headers: { ...API_HEADERS, allow: 'GET, POST' } });
}

// ---------------------------------------------------------------- /callback: back from GitHub
async function callback(request, env, ctx, s) {
  const oauth = s.as.getOAuthApi(env);
  const { request: original, data, headers } = await oauth.finishUpstream(request);
  const params = new URL(request.url).searchParams;
  const deny = () => {
    headers.set('location', authorizationErrorRedirect(original, 'access_denied'));
    return new Response(null, { status: 302, headers });
  };
  if (params.get('error') || !params.get('code')) return deny();

  const githubId = await githubUserId(env, { code: params.get('code'), verifier: data.verifier, callbackUrl: `${s.base}/callback` });
  if (!isAllowedUser(env, githubId)) {
    // Someone else signed in with GitHub: refused, and written to the call log.
    ctx.waitUntil(logCall(env, 'read', { actor: githubId, tool: 'refused', input: { step: 'sign-in' }, result: { reason: 'not the allowed GitHub account' }, ok: false }));
    console.log(JSON.stringify({ path: '/callback', status: 302, reason: 'not_allowed_user' }));
    return deny();
  }
  const { redirectTo } = await oauth.completeAuthorization({
    request: original,
    userId: githubId,
    metadata: {},
    scope: original.scope,
    props: { githubId },       // the only thing the tools need: who is calling
  });
  headers.set('location', redirectTo);
  return new Response(null, { status: 302, headers });
}

// ---------------------------------------------------------------- routing
const under = (path, prefix) => path === prefix || path.startsWith(`${prefix}/`);

// Every response, whichever part made it (our code or the OAuth library), gets the shell's security
// headers where it lacks them: found by the outside scan in Phase 6. Headers already set are kept.
export function harden(res) {
  const out = new Response(res.body, res);   // a copy: some responses (redirects) can't be changed
  for (const [k, v] of Object.entries(API_HEADERS)) if (!out.headers.has(k)) out.headers.set(k, v);
  return out;
}

const app = {
  async fetch(request, env, ctx) {
    const s = servers(env);
    const path = new URL(request.url).pathname;
    try {
      if (path === '/authorize') return await authorize(request, env, s);
      if (path === '/callback') return await callback(request, env, ctx, s);
      if (under(path, '/.well-known/oauth-protected-resource/mcp-read') || under(path, '/mcp-read')) return await s.read.fetch(request, env, ctx);
      if (under(path, '/.well-known/oauth-protected-resource/mcp') || under(path, '/mcp')) return await s.full.fetch(request, env, ctx);
      return await s.as.fetch(request, env, ctx);   // discovery, /oauth/token, /oauth/register, revocation
    } catch (error) {
      if (error instanceof AuthorizationError && error.redirectTo) return Response.redirect(error.redirectTo, 302);
      if (error instanceof AuthorizationError || error instanceof CimdFetchError) {
        console.log(JSON.stringify({ path, status: 400, reason: 'authorization_error' }));
        return messagePage(400, 'Sign-in could not continue', 'This sign-in page expired, was already used, or was opened in another browser. Start again from Claude.');
      }
      console.log(JSON.stringify({ path, status: 500, reason: 'internal' }));
      return messagePage(500, 'Something went wrong', 'Try again in a minute.');
    }
  },
};

export default {
  async fetch(request, env, ctx) {
    return harden(await app.fetch(request, env, ctx));
  },
};
