// D3, D4: the watch rings for new alarms, rings again for the next one, and its silence is the alarm.
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import worker from '../src/index.js';
import { WATCH_CRON, KNOWN_CODES } from '../src/watch.js';

const env = { APP_NAME: 'App', MAIL_FROM: 'no-reply@mail.example.com', RESEND_API_KEY: 're_test', ALERT_EMAIL: 'alerts@example.com',
  SUPABASE_URL: 'https://ref.supabase.co', SUPABASE_PUBLISHABLE_KEY: 'pk', WATCH_EMAIL: 'watch@example.com', WATCH_PASSWORD: 'pw-secret',
  DOOR_KEY: 'door-secret', HC_PING_KEY: 'hc-secret' };
const state = (o = {}) => ({ mode: 'act', locked: false, run_age: 20, red_open: false, orange_open: false, events: [], ...o });
const ev = (id, level, code, action = 'told') => ({ id, level, code, action, at: '2027-01-01T10:00:00Z' });
let db, calls, logs, down;
const realFetch = globalThis.fetch, realLog = console.log;
beforeEach(() => {
  db = state(); calls = []; logs = []; down = () => false;
  console.log = (l) => logs.push(String(l));
  globalThis.fetch = async (url, init) => {
    const u = String(url); calls.push({ url: u, init });
    if (down(u)) return new Response('x', { status: 503 });
    if (u.includes('/auth/v1/')) return Response.json({ access_token: 'tok' });
    if (u.endsWith('/watch_poll')) return Response.json(db);
    if (u.endsWith('/watch_sent')) return new Response(null, { status: 204 });
    return new Response('OK');
  };
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });
const run = (e = env) => worker.scheduled({ cron: WATCH_CRON }, e);
const pings = () => calls.filter((c) => c.url.startsWith('https://hc-ping.com/')).map((c) => c.url.replace('https://hc-ping.com/hc-secret/', ''));
const mails = () => calls.filter((c) => c.url.includes('resend')).map((c) => JSON.parse(c.init.body));
const marked = () => calls.filter((c) => c.url.endsWith('/watch_sent')).flatMap((c) => JSON.parse(c.init.body).p_ids);

test('all quiet: three "I am fine" pings, no email', async () => {
  await run();
  assert.deepEqual(pings(), ['guard', 'alarm-red', 'alarm-orange']);
  assert.deepEqual([mails().length, marked().length], [0, 0]);
});

test('D3: a red alarm rings the phone, explains itself by email and is marked as sent', async () => {
  db = state({ locked: true, red_open: true, events: [ev(7, 'red', 'decoy_used', 'locked')] });
  await run();
  assert.deepEqual(pings(), ['guard', 'alarm-red', 'alarm-red/fail', 'alarm-orange']);
  assert.equal(calls.find((c) => c.url.endsWith('alarm-red/fail')).init.body, 'LOCKED. decoy_used: locked');
  assert.match(mails()[0].subject, /RED ALARM: decoy_used/);
  assert.match(mails()[0].text, /decoy account/);
  assert.doesNotMatch(mails()[0].html, /https?:|<a /);
  assert.deepEqual(marked(), [7]);
});

test('an open alarm is neither closed nor rung again; the next new one rings', async () => {
  db = state({ red_open: true });
  await run();
  assert.deepEqual(pings(), ['guard', 'alarm-orange']);
  calls = []; db = state({ red_open: true, events: [ev(8, 'red', 'rules_changed')] });
  await run();
  assert.deepEqual(pings().slice(1, 3), ['alarm-red', 'alarm-red/fail'], 'closed first, so the phone service sees a change');
});

test('red and orange together ring separately; yellow rings nobody but is ticked off', async () => {
  db = state({ red_open: true, orange_open: true, events: [ev(1, 'yellow', 'unlocked'), ev(2, 'orange', 'admin_added'), ev(3, 'red', 'rules_changed')] });
  await run();
  assert.deepEqual(pings(), ['guard', 'alarm-red', 'alarm-red/fail', 'alarm-orange', 'alarm-orange/fail']);
  assert.deepEqual(marked().sort(), [1, 2, 3]);
  assert.equal(mails().length, 2);
});

test('if the phone service is down the alarm is not marked, so the next run tries again', async () => {
  db = state({ red_open: true, events: [ev(9, 'red', 'decoy_used')] });
  down = (u) => u.includes('hc-ping.com');
  await run();
  assert.deepEqual(marked(), []);
  assert.equal(mails().length, 1, 'the email still goes out');
  const key = () => calls.filter((c) => c.url.includes('resend')).map((c) => c.init.headers['idempotency-key']);
  await run();
  assert.equal(new Set(key()).size, 1, 'and the retry uses the same key, so it arrives once');
});

test('if email is down the phone still rings', async () => {
  db = state({ red_open: true, events: [ev(9, 'red', 'decoy_used')] });
  down = (u) => u.includes('resend');
  await run();
  assert.ok(pings().includes('alarm-red/fail'));
  assert.deepEqual(marked(), [9]);
});

test('D4: a guard that stopped or is switched off fails its check', async () => {
  for (const o of [{ run_age: 301 }, { run_age: -1 }, { mode: 'off' }]) {
    calls = []; db = state(o);
    await run();
    assert.equal(pings()[0], 'guard/fail', JSON.stringify(o));
  }
});

test('D4: when the database does not answer there is no ping at all: the silence is the alarm', async () => {
  for (const part of ['/auth/v1/', '/watch_poll']) {
    calls = []; down = (u) => u.includes(part);
    await run();
    assert.deepEqual(pings(), [], part);
  }
  globalThis.fetch = async () => { throw new TypeError('network'); };
  await run();                                         // and it never throws
});

test('before it is set up the watch does nothing, and the daily job still works', async () => {
  for (const k of ['WATCH_EMAIL', 'WATCH_PASSWORD', 'HC_PING_KEY', 'SUPABASE_URL']) await run({ ...env, [k]: undefined });
  assert.equal(calls.length, 0);
  const q = [];
  await worker.scheduled({ cron: '17 9 * * *' }, { ...env, JOBS: { send: async (b) => q.push(b) } });
  assert.deepEqual(q.map((j) => j.type), ['heartbeat']);
});

test('no secret, name or odd text leaves: not in a ping, an email or a log', async () => {
  db = state({ red_open: true, events: [ev(5, 'red', 'Mario <mario@example.com>', 'see https://evil.example')] });
  await run();
  for (const c of calls) {
    const seen = JSON.stringify({ u: c.url, h: c.init.headers, b: c.init.body });
    if (!c.url.includes('hc-ping.com')) assert.doesNotMatch(seen, /hc-secret/);
    if (!c.url.includes('/rest/v1/')) assert.doesNotMatch(seen, /door-secret/);
    if (!c.url.includes('/auth/v1/')) assert.doesNotMatch(seen, /pw-secret/);
    assert.doesNotMatch(seen, /mario|evil/i);
  }
  assert.doesNotMatch(logs.join(), /secret|mario|evil|@/i);
});

test('the same schedule is in the code and the settings, and every alarm the guard can raise is explained', () => {
  const root = new URL('../../../', import.meta.url);
  assert.ok(readFileSync(new URL('workers/jobs/wrangler.jsonc', root), 'utf8').includes(`"${WATCH_CRON}"`));
  const dir = new URL('supabase/migrations/', root);
  const sql = readdirSync(dir).filter((f) => f.includes('guard')).map((f) => readFileSync(new URL(f, dir), 'utf8')).join('\n');
  const raised = [...sql.matchAll(/(?:guard_event\(|values \()\s*(?:p_level|'(?:red|orange)'), '([a-z_]+)'/g)].map((m) => m[1]);
  assert.ok(raised.length >= 10, `found ${raised.length}`);
  for (const c of raised) assert.ok(KNOWN_CODES.includes(c), c);
});
