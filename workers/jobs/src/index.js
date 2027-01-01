// Jobs Worker (generic app shell, Phase 7 step 5, checklist rows S4 and S5).
// Runs work that should not happen inside a web request: emails now, and later exports, clean-ups
// and app jobs. It has no web address; it wakes for:
//   queue "jobs"      -> run each job. Temporary failure: retry with a growing wait (30 s, 1 min,
//                        2 min, 4 min, 8 min). After 5 retries Cloudflare moves it to "jobs-dlq".
//                        A job that can never work (bad input, unknown type) goes to jobs-dlq at once.
//   queue "jobs-dlq"  -> every dead job becomes an alert email to ALERT_EMAIL (S4: never silent).
//   daily Cron Trigger -> adds one "heartbeat" job, proving the queue and consumer still work.
//   every 5 minutes    -> the watch: reads the guard's alarms and rings your phone (src/watch.js).
// Logs (S5): one JSON line per event with the job id, type, attempt, wait and a fixed reason.
// Never an email address, a name, a subject or any job content.
// A job: { id: "<uuid>", type: "email" | "heartbeat" | "test_fail", ...what that type needs }.
//   email: { to, template, lang: "en" | "es", data: { ...the template's values } }
// Settings: APP_NAME, MAIL_FROM (vars); RESEND_API_KEY, ALERT_EMAIL (secrets); ALERT_LANG (optional var).

import { HANDLERS, PermanentError, sendEmail } from './handlers.js';
import { runWatch, WATCH_CRON } from './watch.js';

const log = (o) => console.log(JSON.stringify(o));
const isId = (v) => typeof v === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(v);
const safeType = (v) => (typeof v === 'string' && /^[a-z_]{1,40}$/.test(v) ? v : 'invalid');

/** Seconds to wait before the next try: doubles each time, at most 15 minutes. */
export function backoff(type, attempts) {
  const base = type === 'test_fail' ? 5 : 30;     // the test job retries fast so the proof takes ~3 minutes
  return Math.min(base * 2 ** Math.max(attempts - 1, 0), 900);
}

async function runJob(msg, env) {
  const job = msg.body && typeof msg.body === 'object' && !Array.isArray(msg.body) ? msg.body : {};
  const id = isId(job.id) ? job.id : msg.id;
  const type = safeType(job.type);
  try {
    const handler = Object.prototype.hasOwnProperty.call(HANDLERS, type) ? HANDLERS[type] : null;
    if (!handler) throw new PermanentError('unknown job type');
    await handler(env, { ...job, id });
    log({ event: 'job_ok', job: id, type, attempt: msg.attempts });
    msg.ack();
  } catch (e) {
    if (e instanceof PermanentError) {
      // Can never work: no retries. Only the id, type and our own reason go on; not the contents.
      await env.JOBS_DLQ.send({ id, type, reason: e.reason, permanent: true });
      log({ event: 'job_failed', job: id, type, attempt: msg.attempts, reason: e.reason });
      msg.ack();
      return;
    }
    const delay = backoff(type, msg.attempts);
    log({ event: 'job_retry', job: id, type, attempt: msg.attempts, delay, reason: String(e.message || 'error').slice(0, 80) });
    msg.retry({ delaySeconds: delay });      // after the last retry, Cloudflare moves it to jobs-dlq
  }
}

async function alertDeadJob(msg, env) {
  const job = msg.body && typeof msg.body === 'object' ? msg.body : {};
  const id = isId(job.id) ? job.id : msg.id;
  const type = safeType(job.type);
  const reason = job.permanent && typeof job.reason === 'string' ? job.reason.slice(0, 80) : 'failed every retry';
  try {
    await sendEmail(env, {
      id: `alert-${id}`,                     // its own idempotency key: one alert per dead job
      to: env.ALERT_EMAIL,
      template: 'alert_job_failed',
      lang: env.ALERT_LANG === 'es' ? 'es' : 'en',
      data: { job: id, type, reason, at: new Date().toISOString().slice(0, 19).replace('T', ' ') },
    });
    log({ event: 'job_dead_alerted', job: id, type, reason });
    msg.ack();
  } catch (e) {
    log({ event: 'alert_failed', job: id, type, attempt: msg.attempts, reason: e instanceof PermanentError ? e.reason : 'email service error' });
    msg.retry({ delaySeconds: 60 });
  }
}

export default {
  async queue(batch, env) {
    const dead = /(^|-)jobs-dlq$/.test(batch.queue);
    for (const msg of batch.messages) {
      if (dead) await alertDeadJob(msg, env); else await runJob(msg, env);
    }
  },

  async scheduled(event, env) {
    if (event.cron === WATCH_CRON) return runWatch(env);
    const id = crypto.randomUUID();
    await env.JOBS.send({ id, type: 'heartbeat' });
    log({ event: 'cron_ok', job: id, type: 'heartbeat' });
  },

  // There is no route to this Worker; if one were ever added by mistake, it answers nothing useful.
  async fetch() {
    return new Response('not found', { status: 404, headers: { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
  },
};
