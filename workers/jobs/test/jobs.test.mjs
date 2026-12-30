// Offline tests for the jobs Worker: fake queue messages, a fake Resend, no network.
// Run: npm run test:jobs
import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { backoff } from '../src/index.js';
import { render, TEMPLATES, TemplateError } from '../src/templates.js';
import { HANDLERS, PermanentError } from '../src/handlers.js';

const ID = '11111111-2222-4333-8444-555555555555';
const TO = 'person@example.com';
let sent, logs, dlq, queued, resendReply;
const realFetch = globalThis.fetch;
const realLog = console.log;

const env = (over = {}) => ({
  APP_NAME: 'App', MAIL_FROM: 'no-reply@mail.example.com', RESEND_API_KEY: 're_test', ALERT_EMAIL: 'alerts@example.com',
  JOBS: { send: async (b) => { queued.push(b); } },
  JOBS_DLQ: { send: async (b) => { dlq.push(b); } },
  ...over,
});
function msg(body, attempts = 1) {
  const m = { id: 'msg-1', body, attempts, acked: false, retried: null };
  m.ack = () => { m.acked = true; };
  m.retry = (o) => { m.retried = o; };
  return m;
}
const run = async (queue, messages, e = env()) => { await worker.queue({ queue, messages }, e); return messages; };

beforeEach(() => {
  sent = []; logs = []; dlq = []; queued = [];
  resendReply = () => new Response(JSON.stringify({ id: 'email-1' }), { status: 200 });
  console.log = (l) => logs.push(String(l));
  globalThis.fetch = async (url, init) => {
    assert.equal(String(url), 'https://api.resend.com/emails');
    sent.push({ headers: init.headers, body: JSON.parse(init.body) });
    return resendReply();
  };
});
afterEach(() => { globalThis.fetch = realFetch; console.log = realLog; });

const emailJob = (over = {}) => ({ id: ID, type: 'email', to: TO, template: 'test', lang: 'en', data: { name: 'Nia' }, ...over });

// ---------- sending
test('an email job sends one email through Resend, with the job id as idempotency key', async () => {
  const [m] = await run('jobs', [msg(emailJob())]);
  assert.equal(m.acked, true);
  assert.equal(sent.length, 1);
  assert.equal(sent[0].headers.authorization, 'Bearer re_test');
  assert.equal(sent[0].headers['idempotency-key'], `job/${ID}`);
  assert.deepEqual(sent[0].body.to, [TO]);
  assert.equal(sent[0].body.from, 'App <no-reply@mail.example.com>');
  assert.equal(sent[0].body.subject, 'App: test email');
  assert.match(sent[0].body.text, /Hi Nia/);
});

test('Spanish template when lang is es; anything else falls back to English', async () => {
  await run('jobs', [msg(emailJob({ lang: 'es' })), msg(emailJob({ lang: 'fr' }))]);
  assert.equal(sent[0].body.subject, 'App: correo de prueba');
  assert.match(sent[0].body.text, /Hola Nia/);
  assert.equal(sent[1].body.subject, 'App: test email');
});

test('values are escaped in the HTML part and line breaks removed from the subject', () => {
  const m = render('test', 'en', { name: '<script>alert(1)</script>"&' }, 'My\nApp');
  assert.doesNotMatch(m.html, /<script>/);
  assert.match(m.html, /&lt;script&gt;alert\(1\)&lt;\/script&gt;&quot;&amp;/);
  assert.doesNotMatch(m.subject, /\n/);
  assert.doesNotMatch(m.html, /<img|https?:\/\/|<a /);        // no images, no remote content, no tracking, no links
});

test('every template has English and Spanish and only uses the values it declares', () => {
  for (const [name, t] of Object.entries(TEMPLATES)) {
    for (const l of ['en', 'es']) {
      assert.ok(t[l] && t[l].subject && t[l].body, `${name} ${l}`);
      const used = new Set([...(t[l].subject + t[l].body).matchAll(/\{\{(\w+)\}\}/g)].map((x) => x[1]));
      for (const k of used) assert.ok(k === 'app' || k === 'contact' || t.vars.includes(k), `${name} ${l} uses ${k}`);
    }
  }
});

// ---------- Step 7: language tag, support contact, owner emails
test('every email says its language (so mail apps don\'t offer to translate it)', () => {
  assert.match(render('mfa_changed', 'es', { name: 'Ana', state: 'activó' }, 'App').html, /^<!doctype html><html lang="es">/);
  assert.match(render('mfa_changed', 'en', { name: 'Ana', state: 'on' }, 'App').html, /^<!doctype html><html lang="en">/);
});

test('the delete emails name the support contact; without one set they are refused, never sent half-filled', () => {
  const m = render('delete_requested', 'es', { name: 'Ana' }, 'App', 'help@example.com');
  assert.match(m.text, /3 días/);
  assert.match(m.text, /help@example\.com/);
  assert.throws(() => render('delete_requested', 'en', { name: 'Ana' }, 'App'), TemplateError);
  assert.throws(() => render('delete_requested', 'en', { name: 'Ana' }, 'App', 'not an address'), TemplateError);
});

test('owner emails go only to ALERT_EMAIL and only from owner templates', async () => {
  const sent = [];
  globalThis.fetch = async (url, init) => { sent.push(JSON.parse(init.body)); return new Response('{}', { status: 200 }); };
  const env = { MAIL_FROM: 'no-reply@mail.example.com', RESEND_API_KEY: 'k', ALERT_EMAIL: 'owner@example.com', APP_NAME: 'App' };
  await HANDLERS.owner_email(env, { id: 'j1', to: 'someone@else.com', template: 'owner_delete_reminder', data: { count: 2 } });
  assert.deepEqual(sent[0].to, ['owner@example.com']);
  assert.doesNotMatch(JSON.stringify(sent[0]), /someone@else/);
  await assert.rejects(() => HANDLERS.owner_email(env, { id: 'j2', template: 'test', data: { name: 'x' } }), PermanentError);
});

// ---------- S4: retries with growing waits, then the dead-letter queue, then an alert
test('a temporary failure (500, 429, network) is retried with a growing wait', async () => {
  for (const [reply, attempts, wait] of [[500, 1, 30], [503, 2, 60], [429, 3, 120]]) {
    resendReply = () => new Response('{}', { status: reply });
    const [m] = await run('jobs', [msg(emailJob(), attempts)]);
    assert.equal(m.acked, false);
    assert.deepEqual(m.retried, { delaySeconds: wait }, `status ${reply}`);
  }
  globalThis.fetch = async () => { throw new TypeError('network'); };
  const [m] = await run('jobs', [msg(emailJob(), 4)]);
  assert.deepEqual(m.retried, { delaySeconds: 240 });
  assert.deepEqual(dlq, []);
});

test('waits double each time and never pass 15 minutes; the test job is fast', () => {
  assert.deepEqual([1, 2, 3, 4, 5].map((a) => backoff('email', a)), [30, 60, 120, 240, 480]);
  assert.equal(backoff('email', 20), 900);
  assert.deepEqual([1, 2, 3, 4, 5].map((a) => backoff('test_fail', a)), [5, 10, 20, 40, 80]);
});

test('the made-to-fail test job is retried every time (Cloudflare moves it to jobs-dlq after the last)', async () => {
  const [m] = await run('jobs', [msg({ id: ID, type: 'test_fail' }, 3)]);
  assert.deepEqual(m.retried, { delaySeconds: 20 });
  assert.equal(m.acked, false);
  assert.deepEqual(sent, []);
});

test('a job that can never work goes straight to jobs-dlq with only its id, type and reason', async () => {
  resendReply = () => new Response(JSON.stringify({ name: 'validation_error' }), { status: 422 });
  const cases = [
    msg(emailJob()),                                          // Resend refuses it
    msg(emailJob({ to: 'not-an-address' })),                  // bad recipient
    msg(emailJob({ template: 'nope' })),                      // unknown template
    msg(emailJob({ data: {} })),                              // missing template value
    msg({ id: ID, type: 'delete_everything' }),               // unknown job type
    msg('just a string'),                                     // not a job at all
  ];
  await run('jobs', cases);
  for (const m of cases) { assert.equal(m.acked, true); assert.equal(m.retried, null); }
  assert.equal(dlq.length, cases.length);
  for (const d of dlq) {
    assert.deepEqual(Object.keys(d).sort(), ['id', 'permanent', 'reason', 'type']);
    assert.doesNotMatch(JSON.stringify(d), /example\.com|Nia/);
  }
});

test('email not set up (no key or sender) is permanent, not retried forever', async () => {
  const [m] = await run('jobs', [msg(emailJob())], env({ RESEND_API_KEY: '' }));
  assert.equal(m.acked, true);
  assert.equal(dlq[0].reason, 'email is not set up');
});

test('in a named app the dead-letter queue "<app>-jobs-dlq" still sends the alert, and "<app>-jobs" runs jobs', async () => {
  await run('my-app-jobs-dlq', [msg({ id: ID, type: 'email', reason: 'bad recipient', permanent: true })]);
  assert.equal(sent.length, 1);
  assert.deepEqual(sent[0].body.to, ['alerts@example.com']);
  await run('my-app-jobs', [msg(emailJob())]);
  assert.deepEqual(sent.at(-1).body.to, [TO]);
});

test('a dead job becomes one alert email to ALERT_EMAIL, naming the job but not its contents', async () => {
  const dead = msg(emailJob(), 6);                            // moved here by Cloudflare after the retries
  await run('jobs-dlq', [dead]);
  assert.equal(dead.acked, true);
  assert.equal(sent.length, 1);
  const e = sent[0].body;
  assert.deepEqual(e.to, ['alerts@example.com']);
  assert.equal(sent[0].headers['idempotency-key'], `job/alert-${ID}`);
  assert.match(e.subject, /alert: a background job failed/);
  assert.match(e.text, new RegExp(ID));
  assert.match(e.text, /Job type: email/);
  assert.match(e.text, /failed every retry/);
  assert.doesNotMatch(e.text + e.html, /person@example\.com|Nia/);
});

test('a permanent failure alert carries its reason; Spanish alerts when ALERT_LANG is es', async () => {
  await run('jobs-dlq', [msg({ id: ID, type: 'email', reason: 'bad recipient', permanent: true })], env({ ALERT_LANG: 'es' }));
  assert.match(sent[0].body.subject, /Alerta/);
  assert.match(sent[0].body.text, /Motivo: bad recipient/);
});

test('if the alert itself cannot be sent, it is retried (and logged)', async () => {
  resendReply = () => new Response('{}', { status: 500 });
  const [m] = await run('jobs-dlq', [msg({ id: ID, type: 'email' })]);
  assert.equal(m.acked, false);
  assert.deepEqual(m.retried, { delaySeconds: 60 });
  assert.ok(logs.some((l) => JSON.parse(l).event === 'alert_failed'));
});

// ---------- S5: logs
test('S5: logs hold the job id, type and status, never an address, a name or content', async () => {
  resendReply = () => new Response('{}', { status: 500 });
  await run('jobs', [msg(emailJob())]);
  resendReply = () => new Response('{}', { status: 200 });
  await run('jobs', [msg(emailJob({ lang: 'es' }))]);
  await run('jobs', [msg(emailJob({ to: 'bad' }))]);
  await run('jobs-dlq', [msg(emailJob(), 6)]);
  assert.ok(logs.length >= 4);
  const all = logs.join('\n');
  assert.doesNotMatch(all, /@|Nia|test email|correo|re_test/);
  for (const l of logs) {
    const o = JSON.parse(l);
    for (const k of Object.keys(o)) assert.ok(['event', 'job', 'type', 'attempt', 'delay', 'reason'].includes(k), k);
  }
});

// ---------- cron and no web address
test('the daily Cron Trigger adds one heartbeat job, and a heartbeat just succeeds', async () => {
  await worker.scheduled({}, env());
  assert.equal(queued.length, 1);
  assert.equal(queued[0].type, 'heartbeat');
  const [m] = await run('jobs', [msg(queued[0])]);
  assert.equal(m.acked, true);
  assert.deepEqual(sent, []);
});

test('there is no web interface: any request gets 404', async () => {
  const r = await worker.fetch(new Request('https://x.example/anything', { method: 'POST' }), env());
  assert.equal(r.status, 404);
});

// ---------- step 6: customer emails
test('confirm and reset emails: the link is clickable in HTML and plain in text', () => {
  const link = 'https://app.example.com/auth/confirm?token_hash=abc123&type=recovery';
  const m = render('reset_password', 'es', { name: 'Ana', link }, 'App');
  assert.equal(m.subject, 'App: restablece tu contraseña');
  assert.match(m.text, /Hola Ana/);
  assert.ok(m.text.includes(link));
  assert.ok(m.html.includes('<a href="https://app.example.com/auth/confirm?token_hash=abc123&amp;type=recovery">'));
  assert.equal((m.html.match(/<a /g) || []).length, 1);
  assert.doesNotMatch(m.html, /<img|<script/);
});

test('a link that is not a plain https address is refused (no javascript:, no quotes, no http)', () => {
  for (const link of ['javascript:alert(1)', 'http://app.example.com/x', 'https://app.example.com/x" onclick="y',
    'https://app.example.com/<b>', 'https://app.example.com', 'ftp://x/y']) {
    assert.throws(() => render('confirm_signup', 'en', { name: 'A', link }, 'App'), /bad link/, link);
  }
});

test('a confirm email job with a bad link goes to the alert, not to the customer', async () => {
  await run('jobs', [msg({ id: ID, type: 'email', to: TO, template: 'confirm_signup', lang: 'en', data: { name: 'A', link: 'javascript:x' } })]);
  assert.deepEqual(sent, []);
  assert.equal(dlq[0].reason, 'bad template input');
});
