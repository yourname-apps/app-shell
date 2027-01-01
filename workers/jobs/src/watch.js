// The watch (Phase 10 step 4, checklist rows D3 and D4). Every 5 minutes it asks the database what the
// guard saw, rings the phone for new red and orange alarms, and emails what each one means.
//
// The phone is rung by Healthchecks.io, a service that waits for regular "I'm fine" signals ("pings")
// and raises the alarm when one fails OR stops coming. Three checks, one project per app:
//   guard         a ping every run while the guard is alive. No ping for 30 minutes = alarm. So if this Worker,
//                 Cloudflare, the database or the guard itself stops, the silence is what alerts you.
//   alarm-red     fails when something red happens; stays failed while it is open (24 hours, or while locked)
//   alarm-orange  the same for orange (6 hours)
// Healthchecks.io notifies when a check CHANGES state. So each new alarm first closes the check and then
// fails it: a second alarm rings again even if the first is still open.
//
// What leaves: a code such as "decoy_used" and what the guard did. Never a name, an email or data.
// An alarm counts as sent only once the phone service accepted it; otherwise the next run tries again.
// Settings: SUPABASE_URL (var); SUPABASE_PUBLISHABLE_KEY, WATCH_EMAIL, WATCH_PASSWORD, HC_PING_KEY, ALERT_EMAIL,
// RESEND_API_KEY, DOOR_KEY (Worker secrets). Until they are set the watch stays off; HC_PING_KEY goes last, it is the switch.

import { doorHeaders, signInHeaders } from '../../../shared/door.js';
import { sendEmail } from './handlers.js';

export const WATCH_CRON = '*/5 * * * *';
const STALE = 300;            // the guard runs every minute; 5 minutes without a run means it stopped
const TIMEOUT = 10_000;       // no call may hang the run
const log = (o) => console.log(JSON.stringify(o));
const word = (v) => (typeof v === 'string' && /^[a-z_]{3,40}$/.test(v) ? v : 'unknown');
const phrase = (v) => (typeof v === 'string' && /^[A-Za-z0-9 ]{1,60}$/.test(v) ? v : 'unknown');

// What each code means and what to do, in plain words, for the email.
const PLAIN = {
  test_alarm: { en: ['This is only a test alarm.', 'Nothing to do. Your alarms work.'],
    es: ['Esta es solo una alarma de prueba.', 'No tienes que hacer nada. Tus alarmas funcionan.'] },
  decoy_used: { en: ['Someone signed in with a decoy account that nobody should ever use.', 'Treat it as a break-in: open the emergency protocol, level red.'],
    es: ['Alguien entró con una cuenta trampa que nadie debería usar.', 'Trátalo como una intrusión: abre el protocolo de emergencia, nivel rojo.'] },
  admin_added_outside: { en: ['An owner, admin or service account was added outside the admin kit.', 'If it was not you, open the emergency protocol, level red.'],
    es: ['Se agregó un propietario, administrador o cuenta de servicio fuera del kit de administración.', 'Si no fuiste tú, abre el protocolo de emergencia, nivel rojo.'] },
  rules_changed: { en: ['The database security rules changed without an update from you.', 'If it was not you, open the emergency protocol, level red.'],
    es: ['Las reglas de seguridad de la base de datos cambiaron sin una actualización tuya.', 'Si no fuiste tú, abre el protocolo de emergencia, nivel rojo.'] },
  service_password_used: { en: ['Someone used the password of one of our servers from somewhere else. The door key refused them.', 'Change that password: playbook 1, "A key or password leaked".'],
    es: ['Alguien usó la contraseña de uno de nuestros servidores desde otro lugar. La llave de la puerta lo rechazó.', 'Cambia esa contraseña: guía 1, "Se filtró una clave o contraseña".'] },
  locked_by_hand: { en: ['The database was locked by hand.', 'If it was not you, open the emergency protocol, level red.'],
    es: ['La base de datos se bloqueó a mano.', 'Si no fuiste tú, abre el protocolo de emergencia, nivel rojo.'] },
  admin_added: { en: ['An owner or admin role was given in the admin kit.', 'If it was not you, remove the role and change your Google and GitHub passwords.'],
    es: ['Se dio un rol de propietario o administrador en el kit de administración.', 'Si no fuiste tú, quita el rol y cambia tus contraseñas de Google y GitHub.'] },
  door_refusals: { en: ['Several requests without the door key reached the database. All were refused.', 'Nothing urgent. If it repeats, rotate the door key and the service passwords.'],
    es: ['Varias solicitudes sin la llave de la puerta llegaron a la base de datos. Todas fueron rechazadas.', 'Nada urgente. Si se repite, cambia la llave y las contraseñas de servicio.'] },
  ai_refusals: { en: ['The AI tools refused the same person again and again.', 'Ask that person what they were doing. The pause ends by itself.'],
    es: ['Las herramientas de IA rechazaron varias veces a la misma persona.', 'Pregúntale qué estaba haciendo. La pausa termina sola.'] },
  ai_read_cap: { en: ['One person reached the daily limit of rows read with the AI tools.', 'Ask that person. The limit resets at midnight UTC.'],
    es: ['Una persona llegó al límite diario de filas leídas con las herramientas de IA.', 'Pregúntale. El límite se reinicia a medianoche UTC.'] },
  ai_write_cap: { en: ['One person reached the daily limit of changes with the AI tools.', 'Check the changes: each one can be undone. The limit resets at midnight UTC.'],
    es: ['Una persona llegó al límite diario de cambios con las herramientas de IA.', 'Revisa los cambios: todos se pueden deshacer. El límite se reinicia a medianoche UTC.'] },
  signin_attack: { en: ['Many failed customer sign-ins in a few minutes. They are already slowed down.', 'Nothing urgent. Look at Cloudflare, Security, Events if it repeats.'],
    es: ['Muchos intentos fallidos de inicio de sesión de clientes en pocos minutos. Ya se están frenando.', 'Nada urgente. Si se repite, mira Cloudflare, Security, Events.'] },
};
const OTHER = { en: ['The guard noticed something unusual.', 'Look at the guard events in the database.'], es: ['El guardián notó algo inusual.', 'Revisa los eventos del guardián en la base de datos.'] };
export const KNOWN_CODES = Object.keys(PLAIN);

async function watchToken(env) {
  const r = await fetch(`${env.SUPABASE_URL}/auth/v1/token?grant_type=password`, {
    method: 'POST',
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, 'content-type': 'application/json', ...(await signInHeaders(env)) },
    signal: AbortSignal.timeout(TIMEOUT),
    body: JSON.stringify({ email: env.WATCH_EMAIL, password: env.WATCH_PASSWORD }),
  });
  if (!r.ok) throw new Error(`sign-in ${r.status}`);
  return (await r.json()).access_token;
}

async function rpc(env, token, fn, args) {
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/rpc/${fn}`, {
    method: 'POST',
    signal: AbortSignal.timeout(TIMEOUT),
    headers: { apikey: env.SUPABASE_PUBLISHABLE_KEY, authorization: `Bearer ${token}`, 'content-type': 'application/json', ...doorHeaders(env) },
    body: JSON.stringify(args),
  });
  if (!r.ok) throw new Error(`${fn} ${r.status}`);
  return r.status === 204 ? null : r.json().catch(() => null);
}

/** One ping to Healthchecks.io. `fail` = raise the alarm. True when it was accepted. */
async function ping(env, slug, fail = false, body = '') {
  try {
    const r = await fetch(`https://hc-ping.com/${encodeURIComponent(env.HC_PING_KEY)}/${slug}${fail ? '/fail' : ''}`, {
      method: 'POST', signal: AbortSignal.timeout(TIMEOUT), headers: { 'content-type': 'text/plain' }, body,
    });
    if (!r.ok) log({ event: 'ping_failed', check: slug, status: r.status });
    return r.ok;
  } catch {
    log({ event: 'ping_failed', check: slug, status: 0 });
    return false;
  }
}

async function email(env, e) {
  const code = word(e.code);
  const lang = env.ALERT_LANG === 'es' ? 'es' : 'en';
  const [what, todo] = (Object.hasOwn(PLAIN, code) ? PLAIN[code] : OTHER)[lang];
  const at = new Date(e.at);
  const time = Number.isNaN(at.getTime()) ? 'unknown' : at.toISOString().slice(0, 19).replace('T', ' ');
  try {
    // The key makes a retry within 24 hours send nothing twice.
    await sendEmail(env, { id: `guard-${Number(e.id)}-${time.replace(/\D/g, '')}`, to: env.ALERT_EMAIL, template: 'guard_alarm', lang,
      data: { level: e.level === 'red' ? (lang === 'es' ? 'ROJA' : 'RED') : (lang === 'es' ? 'naranja' : 'orange'), code, what, todo, action: phrase(e.action), at: time } });
  } catch {
    log({ event: 'alarm_email_failed', id: Number(e.id) });      // the phone alarm doesn't depend on it
  }
}

export async function runWatch(env) {
  if (!env.SUPABASE_URL || !env.WATCH_EMAIL || !env.WATCH_PASSWORD || !env.HC_PING_KEY) { log({ event: 'watch_off' }); return; }

  let token, state;
  try {
    token = await watchToken(env);
    state = await rpc(env, token, 'watch_poll', {});
    if (!state || !Array.isArray(state.events)) throw new Error('watch_poll answered nothing');
  } catch (e) {
    // No "I'm fine" ping: one bad moment passes unnoticed, 30 minutes of this raise the alarm.
    log({ event: 'watch_failed', reason: String(e.message || 'error').slice(0, 60) });
    return;
  }

  const alive = state.mode !== 'off' && state.run_age >= 0 && state.run_age < STALE;
  await ping(env, 'guard', !alive, alive ? `mode ${word(state.mode)}` : state.mode === 'off' ? 'the guard is switched off' : 'the guard stopped running');

  const sent = [];
  for (const [level, slug, open] of [['red', 'alarm-red', state.red_open], ['orange', 'alarm-orange', state.orange_open]]) {
    const fresh = state.events.filter((e) => e.level === level);
    if (fresh.length) {
      const text = `${state.locked ? 'LOCKED. ' : ''}${fresh.map((e) => `${word(e.code)}: ${phrase(e.action)}`).join('; ')}`;
      await ping(env, slug);                                  // close it, so the next line always rings
      if (await ping(env, slug, true, text)) sent.push(...fresh.map((e) => e.id));
      for (const e of fresh) await email(env, e);
    } else if (!open) {
      await ping(env, slug);                                  // nothing open: all well
    }
  }
  // Yellow is only for the record: it rings nobody.
  sent.push(...state.events.filter((e) => e.level !== 'red' && e.level !== 'orange').map((e) => e.id));

  if (sent.length) {
    try { await rpc(env, token, 'watch_sent', { p_ids: sent }); } catch { log({ event: 'watch_sent_failed' }); }
  }
  log({ event: 'watch_ok', alive, sent: sent.length });
}
