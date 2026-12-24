// Email templates, English and Spanish. Each has a subject and a body with {{placeholders}}.
// Rules (S5 and safety):
//  - only the values a template names are used; a missing one is an error (the job goes to the alert);
//  - every value is HTML-escaped in the HTML version and stripped of line breaks in the subject;
//  - no images, no tracking, no remote content; one plain-text and one simple HTML part.
// An app adds its own templates here (or in its own copy), with both languages.

export const TEMPLATES = {
  // Sent by the admin kit's "Send me a test email" button, to the signed-in person only.
  test: {
    vars: ['name'],
    en: { subject: '{{app}}: test email',
          body: 'Hi {{name}},\n\nThis is a test email from {{app}}. If you can read this, email sending works.\n\nNo action is needed.' },
    es: { subject: '{{app}}: correo de prueba',
          body: 'Hola {{name}}:\n\nEste es un correo de prueba de {{app}}. Si puedes leerlo, el envío de correos funciona.\n\nNo tienes que hacer nada.' },
  },
  // Customer accounts (step 6). {{link}} is always an https link to the app's own address,
  // built by the API Worker from the one-time token Supabase gives it.
  confirm_signup: {
    vars: ['name', 'link'],
    en: { subject: '{{app}}: confirm your email',
          body: 'Hi {{name}},\n\nPlease confirm your email address to finish creating your {{app}} account:\n\n{{link}}\n\nThe link works once and expires soon. If you didn\'t sign up, you can ignore this email.' },
    es: { subject: '{{app}}: confirma tu correo',
          body: 'Hola {{name}}:\n\nConfirma tu correo para terminar de crear tu cuenta de {{app}}:\n\n{{link}}\n\nEl enlace funciona una sola vez y caduca pronto. Si no te registraste, puedes ignorar este correo.' },
  },
  reset_password: {
    vars: ['name', 'link'],
    en: { subject: '{{app}}: reset your password',
          body: 'Hi {{name}},\n\nSomeone asked to reset the password of your {{app}} account. To choose a new password, open:\n\n{{link}}\n\nThe link works once and expires soon. If it wasn\'t you, ignore this email: your password stays the same.' },
    es: { subject: '{{app}}: restablece tu contraseña',
          body: 'Hola {{name}}:\n\nAlguien pidió restablecer la contraseña de tu cuenta de {{app}}. Para elegir una nueva, abre:\n\n{{link}}\n\nEl enlace funciona una sola vez y caduca pronto. Si no fuiste tú, ignora este correo: tu contraseña no cambia.' },
  },
  // Security notices: sent after the change, so a customer notices if it wasn't them.
  password_changed: {
    vars: ['name'],
    en: { subject: '{{app}}: your password was changed',
          body: 'Hi {{name}},\n\nThe password of your {{app}} account was just changed, and other devices were signed out.\n\nIf this wasn\'t you, reset your password right away using "Forgot password" on the sign-in page.' },
    es: { subject: '{{app}}: tu contraseña cambió',
          body: 'Hola {{name}}:\n\nLa contraseña de tu cuenta de {{app}} acaba de cambiar y se cerró la sesión en otros dispositivos.\n\nSi no fuiste tú, restablece tu contraseña ahora con "¿Olvidaste tu contraseña?" en la página de inicio de sesión.' },
  },
  mfa_changed: {
    vars: ['name', 'state'],
    en: { subject: '{{app}}: 2-step sign-in was turned {{state}}',
          body: 'Hi {{name}},\n\n2-step sign-in (authenticator app) was just turned {{state}} for your {{app}} account.\n\nIf this wasn\'t you, reset your password right away using "Forgot password" on the sign-in page.' },
    es: { subject: '{{app}}: la verificación en 2 pasos se {{state}}',
          body: 'Hola {{name}}:\n\nLa verificación en 2 pasos (app de autenticación) se {{state}} en tu cuenta de {{app}}.\n\nSi no fuiste tú, restablece tu contraseña ahora con "¿Olvidaste tu contraseña?" en la página de inicio de sesión.' },
  },
  // Sent to ALERT_EMAIL when a job failed every retry (S4). Names the job, never its contents.
  alert_job_failed: {
    vars: ['job', 'type', 'reason', 'at'],
    en: { subject: '{{app}} alert: a background job failed',
          body: 'A background job failed after all its retries and was moved to the dead-letter queue.\n\nJob id: {{job}}\nJob type: {{type}}\nReason: {{reason}}\nTime (UTC): {{at}}\n\nThe job\'s contents are not included. Check the jobs Worker logs with this job id.' },
    es: { subject: 'Alerta de {{app}}: falló una tarea en segundo plano',
          body: 'Una tarea en segundo plano falló tras todos sus reintentos y pasó a la cola de errores.\n\nId de la tarea: {{job}}\nTipo: {{type}}\nMotivo: {{reason}}\nHora (UTC): {{at}}\n\nNo se incluye el contenido de la tarea. Revisa los registros del Worker de tareas con este id.' },
  },
};

export class TemplateError extends Error {}

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// A link may only be a plain https address (no quotes, spaces or angle brackets): it becomes
// a clickable link in the HTML part and stays plain text in the text part.
const LINK_RE = /^https:\/\/[a-z0-9.-]+(?::\d+)?\/[^\s"'<>\\]*$/i;

function fill(text, values, escape) {
  return text.replace(/\{\{(\w+)\}\}/g, (_, k) => {
    if (!(k in values)) throw new TemplateError(`missing value ${k}`);
    if (escape && k === 'link') return `<a href="${esc(values[k])}">${esc(values[k])}</a>`;
    return escape ? esc(values[k]) : String(values[k]);
  });
}

/** Build { subject, text, html } for a template, language and values. Throws TemplateError on bad input. */
export function render(name, lang, data, appName) {
  const t = Object.prototype.hasOwnProperty.call(TEMPLATES, name) ? TEMPLATES[name] : null;
  if (!t) throw new TemplateError('unknown template');
  const l = lang === 'es' ? 'es' : 'en';
  const values = { app: appName || 'App' };
  for (const k of t.vars) {
    const v = data && data[k];
    if (typeof v !== 'string' && typeof v !== 'number') throw new TemplateError(`missing value ${k}`);
    values[k] = String(v).slice(0, k === 'link' ? 2000 : 500);
    if (k === 'link' && !LINK_RE.test(values[k])) throw new TemplateError('bad link');
  }
  const subject = fill(t[l].subject, values, false).replace(/[\r\n]+/g, ' ').slice(0, 200);
  const text = fill(t[l].body, values, false);
  const html = '<!doctype html><html><body style="font-family:Arial,sans-serif;font-size:15px;line-height:1.5;color:#111">'
    + fill(t[l].body, values, true).split('\n\n').map((p) => `<p>${p.replace(/\n/g, '<br>')}</p>`).join('')
    + '</body></html>';
  return { subject, text, html };
}
