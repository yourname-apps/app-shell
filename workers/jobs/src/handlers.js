// What each job type does. A handler either finishes, throws a normal error (temporary: the job
// is retried with a growing wait) or throws PermanentError (it can never work: straight to the alert).
// Handlers never log: src/index.js logs only the job id, type, attempt and status (S5).
import { render, TemplateError } from './templates.js';

export class PermanentError extends Error {
  constructor(reason) { super(reason); this.reason = reason; }
}

const isEmail = (v) => typeof v === 'string' && v.length <= 254 && /^[^@\s<>,;"]+@[^@\s<>,;"]+\.[^@\s<>,;"]+$/.test(v);

/**
 * Send one email through Resend. The job id is the idempotency key, so a retry after a timeout
 * can never send the same email twice (Resend keeps keys for 24 hours).
 */
export async function sendEmail(env, { id, to, template, lang, data }) {
  if (!isEmail(to)) throw new PermanentError('bad recipient');
  if (!env.MAIL_FROM || !env.RESEND_API_KEY) throw new PermanentError('email is not set up');
  let msg;
  try { msg = render(template, lang, data, env.APP_NAME, env.SUPPORT_EMAIL); } catch (e) {
    if (e instanceof TemplateError) throw new PermanentError('bad template input');
    throw e;
  }
  let r;
  try {
    r = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${env.RESEND_API_KEY}`,
        'content-type': 'application/json',
        'idempotency-key': `job/${id}`,
      },
      body: JSON.stringify({ from: `${env.APP_NAME || 'App'} <${env.MAIL_FROM}>`, to: [to], subject: msg.subject, text: msg.text, html: msg.html }),
    });
  } catch { throw new Error('email service unreachable'); }               // network: try again later
  if (r.ok) return;
  const body = await r.json().catch(() => ({}));
  // Try again: rate limit, a server error, or the same key still being processed.
  if (r.status === 429 || r.status >= 500 || (r.status === 409 && body.name === 'concurrent_idempotent_requests')) {
    throw new Error(`email service answered ${r.status}`);
  }
  // Anything else (bad key, unverified domain, invalid request) won't fix itself.
  throw new PermanentError(`email service refused (${r.status})`);
}

const OWNER_TEMPLATES = new Set(['owner_delete_reminder']);

export const HANDLERS = {
  // An email to one person, from a template.
  email: (env, job) => sendEmail(env, job),
  // An email to the owner (ALERT_EMAIL), from the owner templates only. The sender never knows
  // the owner's address: it stays a jobs Worker secret.
  owner_email: async (env, job) => {
    if (!OWNER_TEMPLATES.has(job.template)) throw new PermanentError('not an owner template');
    return sendEmail(env, { ...job, to: env.ALERT_EMAIL, lang: env.ALERT_LANG || 'en' });
  },
  // The daily Cron Trigger's job: proves the queue and its consumer are alive. Does nothing else.
  heartbeat: async () => {},
  // Made to fail (the admin kit's "Run a job that fails" button): every attempt fails, so it shows
  // the retries with growing waits and then the dead-letter alert (S4 proof). It touches nothing.
  test_fail: async () => { throw new Error('this test job always fails'); },
};
