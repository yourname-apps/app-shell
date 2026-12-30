// The decisions behind `npm run setup`: what a valid answer is, and exactly which text changes when an
// app gets its name. Nothing here reads the keyboard or writes a file, so it can be tested in full
// (scripts/test/setup.test.mjs). scripts/setup.mjs asks the questions and saves.
import { createHash } from 'node:crypto';

export class SetupError extends Error {}
const no = (message) => { throw new SetupError(message); };

// ---- Answers -------------------------------------------------------------------------------------

/** The name people see: page titles, emails, the README. */
export function appName(value) {
  const name = String(value ?? '').normalize('NFC').trim().replace(/\s+/g, ' ');
  if (!/^[\p{L}\p{N}][\p{L}\p{N}\p{M} &'-]{1,39}$/u.test(name)) {
    no('Use 2 to 40 characters: letters, numbers, spaces, & \' and -. Start with a letter or a number.');
  }
  return name;
}

/** The short name for Workers, queues and the package: lower case, words joined with "-". */
export function appSlug(value) {
  const slug = String(value ?? '').trim();
  // 24 at most: "<slug>-ai-tools-worker" must fit in 63 characters, with room to read it.
  if (!/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/.test(slug) || slug.length < 2 || slug.length > 24) {
    no('Use 2 to 24 lower-case letters and numbers, with single "-" between words. Start with a letter. Example: my-app');
  }
  if (slug === 'app-shell') no('"app-shell" is the template\'s own name. Choose another one.');
  return slug;
}

/** A first idea for the short name: "Café & Más" -> "cafe-mas". */
export function suggestSlug(name) {
  return name.normalize('NFD').replace(/\p{M}/gu, '').replace(/'/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-')
    .replace(/^[^a-z]+/, '').slice(0, 24).replace(/-+$/, '');
}

/** Real keys must never reach shell.local.json. If a pasted value looks like one, stop. */
export function notASecret(value) {
  if (/(^|\s)(sk_|rk_|sb_secret_|whsec_|v1,whsec_|re_[A-Za-z0-9]{8}|gh[pousr]_|github_pat_|AGE-SECRET-KEY-|postgres(ql)?:\/\/)/i.test(String(value)) || /(^|\s)eyJ[A-Za-z0-9_-]{10}/.test(String(value))) {
    no('That looks like a secret key or a password. It was NOT saved. Keep it in the password manager; this file holds only settings.');
  }
}

const EMAIL = /^[a-z0-9._+-]+@[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}$/;

// Each setting in shell.local.json: `clean` returns the value to save, or says what is wrong.
export const SETTINGS = {
  domain: {
    ask: 'The app\'s domain, without www or https', where: 'Cloudflare → Domain registration',
    clean(v) {
      const d = v.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, '').replace(/^www\./, '');
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\.[a-z]{2,}$/.test(d)) no('That is not a domain. Example: yourdomain.com');
      if (d === 'example.com') no('example.com is only the example. Use your own domain.');
      return d;
    },
  },
  cloudflareAccountId: {
    ask: 'Cloudflare account ID', where: '`npx wrangler whoami`, signed in as this app\'s company',
    clean(v) { const id = v.toLowerCase(); if (!/^[0-9a-f]{32}$/.test(id)) no('The account ID has 32 characters: numbers and the letters a to f.'); return id; },
  },
  supabaseUrl: {
    ask: 'Supabase project address, or just its project ref', where: 'Supabase → Project Settings → General',
    clean(v) {
      const s = v.toLowerCase();
      const ref = (/^https:\/\/([a-z0-9]+)\.supabase\.co\/?$/.exec(s) || /\/project\/([a-z]{20})(?:[/?#]|$)/.exec(s) || /^([a-z]{20})$/.exec(s) || [])[1];
      if (!ref) no('That is not a Supabase project. Example: https://abcdefghijklmnopqrst.supabase.co');
      return `https://${ref}.supabase.co`;
    },
  },
  supportEmail: {
    ask: 'The email address customers can write to', where: 'an inbox you read',
    clean(v) { const e = v.toLowerCase(); if (!EMAIL.test(e)) no('That is not an email address.'); if (e.endsWith('@example.com')) no('example.com is only the example.'); return e; },
  },
  turnstileSiteKey: {
    ask: 'Turnstile site key (the public one)', where: 'Cloudflare → Turnstile → your widget',
    clean(v) { if (!/^0x[A-Za-z0-9_-]{10,60}$/.test(v) || v.includes('YOUR-')) no('The site key starts with 0x.'); return v; },
  },
  accessOidcBase: {
    ask: 'Address of the Access app "AI tools"', where: 'Cloudflare Zero Trust → Applications → AI tools',
    clean(v) {
      const m = /^(https:\/\/[a-z0-9-]+\.cloudflareaccess\.com\/cdn-cgi\/access\/sso\/oidc\/[A-Za-z0-9]+)(?:\/.*)?$/.exec(v);
      if (!m) no('It looks like https://<team>.cloudflareaccess.com/cdn-cgi/access/sso/oidc/<client id>');
      return m[1];
    },
  },
  adminAccessAud: {
    ask: 'AUD tag of the Access app "Admin kit"', where: 'Cloudflare Zero Trust → Applications → Admin kit → Overview',
    clean(v) { const a = v.toLowerCase(); if (!/^[0-9a-f]{64}$/.test(a)) no('The AUD tag has 64 characters: numbers and the letters a to f.'); return a; },
  },
  toolsKvId: {
    ask: 'Id of the key-value store for the AI tools', where: 'printed when you create the store: docs/settings.md, section 7',
    clean(v) { const id = v.toLowerCase(); if (!/^[0-9a-f]{32}$/.test(id)) no('The id has 32 characters: numbers and the letters a to f.'); return id; },
  },
};

export function cleanSetting(key, value) {
  notASecret(value);
  return SETTINGS[key].clean(String(value).trim());
}

/** The saved value if it is a real one, or null if it is missing or still the example text. */
export function savedSetting(local, key) {
  try { return cleanSetting(key, local[key] ?? ''); } catch { return null; }
}

/** The new shell.local.json. Values nobody answered keep what they had; other keys are left alone. */
export function buildLocal(example, current, answers) {
  const next = { ...example, ...current };
  const oldDomain = savedSetting({ ...current }, 'domain');
  Object.assign(next, answers);
  if (answers.domain && answers.domain !== oldDomain) {
    // These two follow the domain, unless you had set something else on purpose.
    const was = (d) => ({ origins: JSON.stringify([`https://${d}`]), mail: `no-reply@mail.${d}` });
    const defaults = ['example.com', oldDomain].filter(Boolean).map(was);
    if (!current.allowedOrigins || defaults.some((d) => d.origins === JSON.stringify(current.allowedOrigins))) next.allowedOrigins = [`https://${answers.domain}`];
    if (!current.mailFrom || defaults.some((d) => d.mail === current.mailFrom)) next.mailFrom = `no-reply@mail.${answers.domain}`;
  }
  return next;
}

// ---- Names ---------------------------------------------------------------------------------------

const TEMPLATE = 'app-shell';
const WORKERS = { api: 'api-worker', app: 'app-worker', admin: 'admin-worker', 'ai-tools': 'ai-tools-worker', jobs: 'jobs-worker' };
const LIMITERS = { api: [1001, 1005, 1006], admin: [1003, 1004], 'ai-tools': [1002] };

const prefixed = (id, name) => (id.slug ? `${id.slug}-${name}` : name);
const html = (s) => s.replace(/&/g, '&amp;').replace(/'/g, '&#39;');
const js = (s) => s.replace(/'/g, "\\'");

/** Rate-limit counters are shared inside a Cloudflare account by number, so each app gets its own numbers. */
export function limiterId(slug, n) {
  if (!slug) return String(n);
  return String((createHash('sha256').update(slug).digest().readUInt32BE(0) % 200000 + 1) * 10000 + n);
}

const intro = (id) => (id.slug
  ? `# ${id.name}\n\nMade from the ${TEMPLATE} template (which version: \`shell.config.json\`). The template is graded 9 / 10 on its\nown security checklist (\`checks/grade-v1.2.md\`). This app needs its own check before its first real user.\n`
  : `# ${TEMPLATE}\n\nAn empty, security-first template for new apps. It holds no app data, no app tables and no app names.\nEvery app made from it gets its own database, keys and domain.\n\nGraded 9 / 10 on its own security checklist (\`checks/grade-v1.2.md\`).\n`);

/**
 * Every place a name appears, as [file, text(id), how many times]. `id` is { name, slug }; the template
 * itself is { name: 'App', slug: '' }. Internal names (database roles, functions, service accounts,
 * bindings) are not here on purpose: nobody sees them, and the security tests rely on them.
 */
export function places() {
  const list = [
    ['package.json', (id) => `"name": "${id.slug || TEMPLATE}",`, 1],
    ['package.json', (id) => `"description": ${JSON.stringify(id.slug ? id.name : 'Empty, security-first app shell template')},`, 1],
    ['package-lock.json', (id) => `"name": "${id.slug || TEMPLATE}",`, 2],
    ['.gitleaks.toml', (id) => `title = "${id.slug || TEMPLATE} secret rules"`, 1],
    ['supabase/config.jsonc', (id) => `"project_id": "${id.slug || TEMPLATE}",`, 1],
    ['README.md', intro, 1],
    ['workers/app/public/index.html', (id) => `<title>${html(id.name)}</title>`, 1],
    ['workers/app/public/index.html', (id) => `<span class="logo" data-i="app">${html(id.name)}</span>`, 1],
    ['workers/app/public/app.js', (id) => `      app: '${js(id.name)}', loading:`, 2],
    ['workers/admin/public/index.html', (id) => `<title>${id.slug ? `${html(id.name)} · ` : ''}Admin kit</title>`, 1],
    ['workers/ai-tools/src/index.js', (id) => `'${js(id.slug ? id.name : TEMPLATE)} AI tools (read only)' : '${js(id.slug ? id.name : TEMPLATE)} AI tools'`, 1],
    ['workers/jobs/wrangler.jsonc', (id) => `"APP_NAME": ${JSON.stringify(id.name)} }`, 1],
    ['workers/jobs/wrangler.jsonc', (id) => `"queue": "${prefixed(id, 'jobs')}",`, 2],
    ['workers/jobs/wrangler.jsonc', (id) => `"queue": "${prefixed(id, 'jobs-dlq')}",`, 2],
    ['workers/jobs/wrangler.jsonc', (id) => `"dead_letter_queue": "${prefixed(id, 'jobs-dlq')}"`, 1],
    ['workers/api/wrangler.jsonc', (id) => `"queue": "${prefixed(id, 'jobs')}",`, 1],
    ['workers/admin/wrangler.jsonc', (id) => `"queue": "${prefixed(id, 'jobs')}",`, 1],
    ['docs/settings.md', (id) => `| Queues | \`${prefixed(id, 'jobs')}\` and \`${prefixed(id, 'jobs-dlq')}\` |`, 1],
    ['docs/settings.md', (id) => `payments on, \`${prefixed(id, 'api-worker')}\` also`, 1],
    ['docs/settings.md', (id) => `| Worker secrets, \`${prefixed(id, 'api-worker')}\` |`, 1],
  ];
  for (const [dir, name] of Object.entries(WORKERS)) {
    list.push([`workers/${dir}/wrangler.jsonc`, (id) => `"name": "${prefixed(id, name)}",`, 1]);
    // Section 9 of the settings page: the names you type in `wrangler secret put ... --name`.
    list.push(['docs/settings.md', (id) => `\n| \`${prefixed(id, name)}\` | `, 1]);
  }
  for (const [dir, ids] of Object.entries(LIMITERS)) {
    for (const n of ids) list.push([`workers/${dir}/wrangler.jsonc`, (id) => `"namespace_id": "${limiterId(id.slug, n)}"`, 1]);
  }
  return list;
}

/**
 * Works out every change from one name to another. `read(file)` returns a file's text.
 * All or nothing: if any place doesn't look as expected, it stops and no file is touched.
 * Returns { files: { path: newText }, changes: [{ file, from, to }] }.
 */
export function planRename(read, from, to) {
  const files = {}, changes = [];
  if (from.name === to.name && from.slug === to.slug) return { files, changes };
  const todo = places();
  for (const file of new Set(todo.map((p) => p[0]))) {
    const text = read(file);
    // Find every place in the ORIGINAL text first, then write once: a new name can never be renamed again.
    const spots = [];
    for (const [, make, times] of todo.filter((p) => p[0] === file)) {
      const a = make(from), b = make(to);
      const at = [];
      for (let i = text.indexOf(a); i !== -1; i = text.indexOf(a, i + a.length)) at.push(i);
      if (at.length !== times) no(`${file}: expected ${times} × ${JSON.stringify(a.trim())}, found ${at.length}. Was this file changed by hand? Nothing was saved.`);
      if (a !== b) { for (const i of at) spots.push([i, a, b]); changes.push({ file, from: a.trim(), to: b.trim() }); }
    }
    spots.sort((x, y) => x[0] - y[0]);
    let out = '', pos = 0;
    for (const [i, a, b] of spots) {
      if (i < pos) no(`${file}: two changes overlap. Nothing was saved.`);
      out += text.slice(pos, i) + b; pos = i + a.length;
    }
    if (spots.length) files[file] = out + text.slice(pos);
  }
  return { files, changes };
}
