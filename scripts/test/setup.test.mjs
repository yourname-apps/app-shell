// Tests for the setup command. Offline; they never change the repo's own files. Run: npm run test:setup
// They also pass in an app made from the template, whatever its name is.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { SetupError, SETTINGS, appName, appSlug, suggestSlug, cleanSetting, savedSetting, buildLocal, planRename, places, limiterId } from '../setup-lib.mjs';

const root = new URL('../../', import.meta.url);
const read = (f) => readFileSync(new URL(f, root), 'utf8').replace(/\r\n/g, '\n');
const now = JSON.parse(read('shell.config.json')).app;
const example = JSON.parse(read('shell.local.example.json'));
const OTHER = { name: "Zoë's Q&A Test", slug: 'zq-test' };
const stops = (fn, pattern = /./) => assert.throws(fn, (e) => e instanceof SetupError && pattern.test(e.message));
const files = [...new Set(places().map((p) => p[0]))];
const originals = Object.fromEntries(files.map((f) => [f, read(f)]));
const after = (plan, base) => ({ ...base, ...plan.files });

test('names: good ones pass, risky characters stop', () => {
  assert.equal(appName('  My   App '), 'My App');
  for (const ok of ['Café Olé', "Zoë's", 'A&B', 'App 2', 'Niño-Club']) assert.equal(appName(ok), ok);
  for (const bad of ['', 'A', '<b>x</b>', 'a"b', 'a\\b', 'a`b', 'a$b', 'a,b', 'a\nb<', 'x@y', ' - ', 'a'.repeat(41)]) stops(() => appName(bad));
  for (const ok of ['my-app', 'ab', 'a1']) assert.equal(appSlug(ok), ok);
  for (const bad of ['', 'a', 'My-App', '1app', 'my--app', '-a', 'a-', 'a b', 'a_b', 'app-shell', 'a'.repeat(25), 'a;b']) stops(() => appSlug(bad));
  assert.equal(suggestSlug('Café & Más 2'), 'cafe-mas-2');
  assert.equal(suggestSlug('123 Go'), 'go');
  assert.equal(suggestSlug("Zoë's Club"), 'zoes-club');
});

test('renaming and renaming back gives the same files, byte for byte', () => {
  const there = after(planRename((f) => originals[f], now, OTHER), originals);
  const back = after(planRename((f) => there[f], OTHER, now), there);
  for (const f of files) { assert.notEqual(there[f], originals[f], `${f} was not renamed`); assert.equal(back[f], originals[f], f); }
});

test('a new name that contains the old one is replaced once, not twice', () => {
  const a = { name: 'App', slug: 'jobs' }, b = { name: 'App App', slug: 'jobs-jobs' };
  const one = after(planRename((f) => originals[f], now, a), originals);
  const two = after(planRename((f) => one[f], a, b), one);
  const cfg = parse(two['workers/jobs/wrangler.jsonc']);
  assert.equal(cfg.name, 'jobs-jobs-jobs-worker');
  assert.deepEqual(cfg.queues.producers.map((q) => q.queue), ['jobs-jobs-jobs', 'jobs-jobs-jobs-dlq']);
});

test('a file changed by hand stops everything', () => {
  stops(() => planRename((f) => (f === 'README.md' ? '# Something else\n' : originals[f]), now, OTHER), /README\.md.*Nothing was saved/);
});

test('the same name again changes nothing', () => assert.deepEqual(planRename((f) => originals[f], now, now), { files: {}, changes: [] }));

const parse = (text) => JSON.parse(text.replace(/("(?:\\.|[^"\\])*")|\/\/[^\n]*/g, (m, s) => s || ''));
test('after a rename: settings still parse, queues match on both sides, no two apps share a name or a counter', () => {
  const seen = { names: new Set(), queues: new Set(), counters: new Set() };
  for (const id of [now, OTHER, { name: 'Two', slug: 'two' }]) {
    const all = after(planRename((f) => originals[f], now, id), originals);
    const cfg = Object.fromEntries(readdirSync(new URL('workers/', root)).map((d) => [d, parse(all[`workers/${d}/wrangler.jsonc`])]));
    const used = cfg.jobs.queues.consumers.map((c) => c.queue);
    for (const d of ['api', 'admin']) assert.ok(used.includes(cfg[d].queues.producers[0].queue), `${d} adds jobs to a queue nobody reads`);
    assert.equal(cfg.jobs.queues.consumers[0].dead_letter_queue, used[1]);
    assert.match(used[1], /(^|-)jobs-dlq$/);           // what the jobs Worker looks for
    assert.doesNotMatch(used[0], /(^|-)jobs-dlq$/);
    assert.equal(cfg.jobs.vars.APP_NAME, id.name);
    for (const q of used) { assert.ok(!seen.queues.has(q), q); seen.queues.add(q); }
    for (const c of Object.values(cfg)) {
      assert.ok(c.name.length <= 63 && !seen.names.has(c.name), c.name); seen.names.add(c.name);
      for (const r of c.ratelimits || []) { assert.ok(!seen.counters.has(r.namespace_id), r.namespace_id); seen.counters.add(r.namespace_id); }
    }
    for (const f of ['package.json', 'package-lock.json']) assert.equal(JSON.parse(all[f]).name, id.slug || 'app-shell');
    for (const c of Object.values(cfg)) assert.ok(all['docs/settings.md'].includes(`| \`${c.name}\` |`), `${c.name} is missing in docs/settings.md`);
  }
});

test('every Worker and rate limit is in the list of places', () => {
  for (const d of readdirSync(new URL('workers/', root))) {
    const n = (parse(read(`workers/${d}/wrangler.jsonc`)).ratelimits || []).length;
    assert.equal(places().filter(([f, make]) => f === `workers/${d}/wrangler.jsonc` && make(now).startsWith('"namespace_id"')).length, n, d);
    assert.ok(files.includes(`workers/${d}/wrangler.jsonc`), d);
  }
  assert.equal(limiterId('', 1001), '1001');
  assert.ok(Number(limiterId('zq-test', 1001)) < 2 ** 31);
});

test('a name with & and \' is safe in the page and in the script', () => {
  const all = after(planRename((f) => originals[f], now, OTHER), originals);
  assert.ok(all['workers/app/public/index.html'].includes('<title>Zoë&#39;s Q&amp;A Test</title>'));
  assert.ok(all['workers/app/public/app.js'].includes("app: 'Zoë\\'s Q&A Test',"));
});

test('settings: what people really paste is accepted and tidied', () => {
  assert.equal(cleanSetting('domain', ' https://www.MyApp.com/x '), 'myapp.com');
  const ref = 'abcdefghijklmnopqrst';
  for (const v of [ref, `https://${ref}.supabase.co/`, `https://supabase.com/dashboard/project/${ref}/settings`]) assert.equal(cleanSetting('supabaseUrl', v), `https://${ref}.supabase.co`);
  const base = 'https://team.cloudflareaccess.com/cdn-cgi/access/sso/oidc/abc123';
  assert.equal(cleanSetting('accessOidcBase', `${base}/.well-known/openid-configuration`), base);
  assert.equal(cleanSetting('cloudflareAccountId', 'A'.repeat(32)), 'a'.repeat(32));
});

test('settings: wrong values and example text stop', () => {
  for (const [k, v] of [['domain', 'example.com'], ['domain', 'nope'], ['domain', 'a b.com'], ['supabaseUrl', 'https://evil.com'], ['supabaseUrl', 'https://abc.supabase.co.evil.com'],
    ['supportEmail', 'help@example.com'], ['supportEmail', 'x'], ['toolsKvId', 'abc'], ['adminAccessAud', 'a'.repeat(63)], ['turnstileSiteKey', '1x000']]) stops(() => cleanSetting(k, v));
  for (const k of Object.keys(SETTINGS)) assert.equal(savedSetting(example, k), null, `${k}: the example text counts as missing`);
  assert.ok(Object.keys(SETTINGS).every((k) => k in example));
});

test('settings: a pasted secret is refused, whatever the question', () => {
  // Built from pieces so the secret scanner doesn't take these made-up values for real keys.
  const fakes = ['sk' + '_live_x', 'rk' + '_test_x', 'sb_' + 'secret_x', 'whsec' + '_x', 'v1,whsec' + '_x', 're' + '_abcdefgh1', 'gh' + 'p_x', 'ey' + 'Jabcdefghijkl', 'AGE-SECRET' + '-KEY-1X', 'postgres' + 'ql://u:p@h/db'];
  for (const f of fakes) for (const k of Object.keys(SETTINGS)) stops(() => cleanSetting(k, f), /NOT saved/);
});

test('shell.local.json: the domain fills two settings, and nothing you set is lost', () => {
  const first = buildLocal(example, {}, { domain: 'one.com' });
  assert.deepEqual([first.allowedOrigins, first.mailFrom], [['https://one.com'], 'no-reply@mail.one.com']);
  assert.deepEqual(first.payments, { enabled: false, live: false });
  const moved = buildLocal(example, { ...first, extra: 1 }, { domain: 'two.com' });
  assert.deepEqual([moved.allowedOrigins, moved.mailFrom, moved.extra], [['https://two.com'], 'no-reply@mail.two.com', 1]);
  const mine = { ...first, allowedOrigins: ['https://a.com', 'https://b.com'], mailFrom: 'hi@x.com', payments: { enabled: true, live: true } };
  const kept = buildLocal(example, mine, { domain: 'two.com' });
  assert.deepEqual([kept.allowedOrigins, kept.mailFrom, kept.payments], [mine.allowedOrigins, mine.mailFrom, mine.payments]);
  assert.deepEqual(buildLocal(example, mine, {}), mine);
});
