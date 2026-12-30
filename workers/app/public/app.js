// Customer pages script. Safety rules:
//  - it never sees a token: the API Worker keeps the session in locked cookies (S11);
//  - every value from the server is shown as plain text (textContent), never as HTML;
//  - the one-time token in an email link is sent to the API once, then removed from the address bar;
//  - after 30 minutes without activity it signs out (the API also forgets an idle session by itself).
'use strict';
(function () {
  var T = {
    en: {
      app: 'App', loading: 'Loading…', email: 'Email', password: 'Password', name: 'Name', language: 'Language',
      signinTitle: 'Sign in', signinBtn: 'Sign in', forgotLink: 'Forgot your password?', signupLink: 'Create an account',
      signupTitle: 'Create your account', signupBtn: 'Create account', haveAccount: 'I already have an account',
      pwHint: 'At least 12 characters. A few words you’ll remember work well. Passwords found in data leaks are refused.',
      checkTitle: 'Check your email', checkText: 'If this address can be used, we sent a link to it. Open it to continue. Check Spam if you don’t see it.',
      backSignin: 'Back to sign in', forgotTitle: 'Reset your password', sendLink: 'Send me a link',
      resetTitle: 'Choose a new password', newPassword: 'New password', repeatPassword: 'Repeat it', savePassword: 'Save the new password',
      code: '6-digit code from your authenticator app', mfaTitle: '2-step sign-in', verify: 'Verify', hello: 'Hello', save: 'Save',
      mfaStart: 'Turn on with an authenticator app', mfaScan: 'Scan this code with your authenticator app (or type the key below), then enter the 6-digit code it shows.',
      mfaKey: 'Key:', mfaConfirm: 'Turn on', mfaOff: 'Turn off', mfaIsOn: '2-step sign-in is on: you need your password and a code.', mfaIsOff: '2-step sign-in is off.',
      changeTitle: 'Change password', currentPassword: 'Current password', changeBtn: 'Change password',
      lockedTitle: 'Your account is locked', lockedText: 'We received your request to delete your account. The admin is checking this request.',
      lockedRestore: 'You have 3 days to restore your account. Contact the admin to recover it:',
      membersTitle: 'People I look after', membersHint: 'For example a child: people with no sign-in of their own.',
      emailOptional: 'Email (optional)', birthYear: 'Birth year (optional)', addMember: 'Add', saveMember: 'Save changes', cancel: 'Cancel',
      edit: 'Edit', remove: 'Remove', noMembers: 'No one yet.', born: 'born',
      linksTitle: 'Linked accounts', linksHint: 'Link with another adult. It starts only when they accept, allows only what you choose, and either of you can end it.',
      inviteEmail: 'Their email', rView: 'view', rManage: 'manage', rPay: 'pay', sendInvite: 'Send invite', noLinks: 'No linked accounts.',
      inviteSent: 'Invite sent. They’ll get an email and can accept it within 7 days.',
      invitePending: 'Invite sent · waiting', expires: 'expires', invitedYou: 'wants to link with you', canYou: 'can', youCan: 'you can',
      accept: 'Accept', decline: 'Decline', end: 'End link', cancelInvite: 'Cancel', needRight: 'Choose at least one: view, manage or pay.',
      dataTitle: 'My data', dataHint: 'Download everything we keep about you and the people you look after, or ask to delete your account. Both need your password.',
      download: 'Download my data', downloaded: 'Your data was downloaded.', deleteSure: 'I understand: my account is locked at once, the admin deletes it after checking, and I have 3 days to restore it.',
      deleteBtn: 'Delete my account', needSure: 'Tick the box to confirm.', confirmRemove: 'Remove this person? If no one else looks after them, their details are deleted.',
      historyTitle: 'Recent activity', signout: 'Sign out', saved: 'Saved.',
      payTitle: 'Purchases and plans', payFor: 'Pay for', payMe: 'Me', payBuy: 'Buy', paySubscribe: 'Subscribe', payPerMonth: '/ month', payPerYear: '/ year',
      payHistory: 'My purchases', payNone: 'Nothing yet.', payAccessNone: 'No active purchases or plans.', payUntil: 'until', payForever: 'no end date',
      payPortal: 'Manage cards, invoices and plans', payNote: 'Payment happens on Stripe’s secure page. We never see or keep your card.', payFor2: 'for', payRefunded: 'refunded', payNoRenew: 'won’t renew', payRefundedPart: 'partly refunded',
      payGoing: 'Opening Stripe’s secure page…', doneTitle: 'Thank you', doneWaiting: 'Waiting for Stripe to confirm your payment. This page updates by itself.',
      doneOk: 'Payment confirmed. It now shows in your account.', doneSlow: 'Stripe hasn’t confirmed it yet. Nothing more to do: it shows in your account as soon as it arrives.',
      doneBack: 'Back to my account',
      confirmed: 'Email confirmed. Welcome!', resetDone: 'Password changed. Please sign in with the new one.', changed: 'Password changed. Other devices were signed out.',
      mfaNowOn: '2-step sign-in is now on.', mfaNowOff: '2-step sign-in is now off.', idleOut: 'You were signed out after 30 minutes without activity.',
      signedOut: 'You are signed out.', checkHuman: 'Please complete the check above.', repeatMismatch: 'The two passwords are different.',
      needEmail: 'Enter a valid email.', needName: 'Enter your name.', needCode: 'Enter the 6-digit code.', needPassword: 'Enter your password.',
      ev: { signup: 'Account created', confirm: 'Email confirmed', signin: 'Sign-in', mfa: '2-step code', signout: 'Signed out', reset_request: 'Reset link asked',
            password_reset: 'Password reset', password_change: 'Password changed', mfa_on: '2-step turned on', mfa_off: '2-step turned off', profile_change: 'Profile changed' },
      failed: 'failed',
      errors: { wrong_email_or_password: 'Email or password is wrong.', email_not_confirmed: 'Please confirm your email first (check your inbox).',
        password_length: 'The password must be 12 to 72 characters.', password_leaked: 'This password appears in known data leaks. Please choose another one.',
        check_unavailable: 'We can’t check passwords right now. Please try again in a minute.', too_many_requests: 'Too many tries. Please wait a minute.',
        verification_failed: 'The check didn’t pass. Please try again.', link_invalid: 'This link is no longer valid. Ask for a new one.',
        code_wrong: 'That code didn’t work. Try the newest code.', mfa_required: 'Enter the code from your authenticator app too.',
        current_wrong: 'The current password is wrong.', signed_out: 'Please sign in again.', invalid_fields: 'Please check the fields.',
        mfa_already_on: '2-step sign-in is already on.', account_locked: 'This account is locked: a request to delete it is being checked.',
        not_allowed: 'You can’t do that.', not_found: 'That is no longer there.', too_many: 'You reached the limit for this. Try again tomorrow.',
        already_active: 'This plan is already active for that person.', payments_off: 'Payments aren’t available right now.',
        no_account: 'There’s no account with that email. Check the spelling.', network: 'Could not reach the server. Check your connection.', other: 'Something went wrong. Please try again.' },
    },
    es: {
      app: 'App', loading: 'Cargando…', email: 'Correo', password: 'Contraseña', name: 'Nombre', language: 'Idioma',
      signinTitle: 'Iniciar sesión', signinBtn: 'Entrar', forgotLink: '¿Olvidaste tu contraseña?', signupLink: 'Crear una cuenta',
      signupTitle: 'Crea tu cuenta', signupBtn: 'Crear cuenta', haveAccount: 'Ya tengo una cuenta',
      pwHint: 'Al menos 12 caracteres. Unas palabras que recuerdes funcionan bien. Se rechazan contraseñas que aparecen en filtraciones.',
      checkTitle: 'Revisa tu correo', checkText: 'Si esta dirección se puede usar, te enviamos un enlace. Ábrelo para continuar. Revisa Spam si no lo ves.',
      backSignin: 'Volver a iniciar sesión', forgotTitle: 'Restablece tu contraseña', sendLink: 'Envíame un enlace',
      resetTitle: 'Elige una contraseña nueva', newPassword: 'Contraseña nueva', repeatPassword: 'Repítela', savePassword: 'Guardar la contraseña nueva',
      code: 'Código de 6 dígitos de tu app de autenticación', mfaTitle: 'Verificación en 2 pasos', verify: 'Verificar', hello: 'Hola', save: 'Guardar',
      mfaStart: 'Activar con una app de autenticación', mfaScan: 'Escanea este código con tu app de autenticación (o escribe la clave de abajo) y luego escribe el código de 6 dígitos.',
      mfaKey: 'Clave:', mfaConfirm: 'Activar', mfaOff: 'Desactivar', mfaIsOn: 'La verificación en 2 pasos está activa: necesitas tu contraseña y un código.', mfaIsOff: 'La verificación en 2 pasos está desactivada.',
      changeTitle: 'Cambiar contraseña', currentPassword: 'Contraseña actual', changeBtn: 'Cambiar contraseña',
      lockedTitle: 'Tu cuenta está bloqueada', lockedText: 'Recibimos tu solicitud para eliminar tu cuenta. El administrador está revisando esta solicitud.',
      lockedRestore: 'Tienes 3 días para restablecer tu cuenta. Comunícate con el administrador para recuperarla:',
      membersTitle: 'Personas a mi cargo', membersHint: 'Por ejemplo, un hijo: personas sin inicio de sesión propio.',
      emailOptional: 'Correo (opcional)', birthYear: 'Año de nacimiento (opcional)', addMember: 'Agregar', saveMember: 'Guardar cambios', cancel: 'Cancelar',
      edit: 'Editar', remove: 'Quitar', noMembers: 'Todavía nadie.', born: 'nació en',
      linksTitle: 'Cuentas vinculadas', linksHint: 'Vincúlate con otro adulto. Empieza solo cuando acepta, permite solo lo que elijas y cualquiera de los dos puede terminarlo.',
      inviteEmail: 'Su correo', rView: 'ver', rManage: 'administrar', rPay: 'pagar', sendInvite: 'Enviar invitación', noLinks: 'No hay cuentas vinculadas.',
      inviteSent: 'Invitación enviada. Recibirá un correo y podrá aceptarla en 7 días.',
      invitePending: 'Invitación enviada · esperando', expires: 'caduca', invitedYou: 'quiere vincularse contigo', canYou: 'puede', youCan: 'tú puedes',
      accept: 'Aceptar', decline: 'Rechazar', end: 'Terminar vínculo', cancelInvite: 'Cancelar', needRight: 'Elige al menos uno: ver, administrar o pagar.',
      dataTitle: 'Mis datos', dataHint: 'Descarga todo lo que guardamos sobre ti y las personas a tu cargo, o pide eliminar tu cuenta. Ambas cosas necesitan tu contraseña.',
      download: 'Descargar mis datos', downloaded: 'Se descargaron tus datos.', deleteSure: 'Entiendo: mi cuenta se bloquea al instante, el administrador la elimina tras revisarla y tengo 3 días para restablecerla.',
      deleteBtn: 'Eliminar mi cuenta', needSure: 'Marca la casilla para confirmar.', confirmRemove: '¿Quitar a esta persona? Si nadie más está a su cargo, se eliminan sus datos.',
      historyTitle: 'Actividad reciente', signout: 'Cerrar sesión', saved: 'Guardado.',
      payTitle: 'Compras y planes', payFor: 'Pagar por', payMe: 'Yo', payBuy: 'Comprar', paySubscribe: 'Suscribirme', payPerMonth: '/ mes', payPerYear: '/ año',
      payHistory: 'Mis compras', payNone: 'Todavía nada.', payAccessNone: 'No hay compras ni planes activos.', payUntil: 'hasta', payForever: 'sin fecha de fin',
      payPortal: 'Gestionar tarjetas, facturas y planes', payNote: 'El pago se hace en la página segura de Stripe. Nunca vemos ni guardamos tu tarjeta.', payFor2: 'para', payRefunded: 'reembolsado', payNoRenew: 'no se renueva', payRefundedPart: 'reembolso parcial',
      payGoing: 'Abriendo la página segura de Stripe…', doneTitle: 'Gracias', doneWaiting: 'Esperando que Stripe confirme tu pago. Esta página se actualiza sola.',
      doneOk: 'Pago confirmado. Ya aparece en tu cuenta.', doneSlow: 'Stripe todavía no lo confirmó. No tienes que hacer nada: aparecerá en tu cuenta en cuanto llegue.',
      doneBack: 'Volver a mi cuenta',
      confirmed: 'Correo confirmado. ¡Bienvenido!', resetDone: 'Contraseña cambiada. Inicia sesión con la nueva.', changed: 'Contraseña cambiada. Se cerró la sesión en otros dispositivos.',
      mfaNowOn: 'La verificación en 2 pasos está activa.', mfaNowOff: 'La verificación en 2 pasos está desactivada.', idleOut: 'Se cerró tu sesión tras 30 minutos sin actividad.',
      signedOut: 'Has cerrado sesión.', checkHuman: 'Completa la verificación de arriba.', repeatMismatch: 'Las dos contraseñas son diferentes.',
      needEmail: 'Escribe un correo válido.', needName: 'Escribe tu nombre.', needCode: 'Escribe el código de 6 dígitos.', needPassword: 'Escribe tu contraseña.',
      ev: { signup: 'Cuenta creada', confirm: 'Correo confirmado', signin: 'Inicio de sesión', mfa: 'Código de 2 pasos', signout: 'Sesión cerrada', reset_request: 'Enlace de restablecimiento pedido',
            password_reset: 'Contraseña restablecida', password_change: 'Contraseña cambiada', mfa_on: '2 pasos activado', mfa_off: '2 pasos desactivado', profile_change: 'Perfil cambiado' },
      failed: 'falló',
      errors: { wrong_email_or_password: 'El correo o la contraseña no son correctos.', email_not_confirmed: 'Primero confirma tu correo (revisa tu bandeja).',
        password_length: 'La contraseña debe tener de 12 a 72 caracteres.', password_leaked: 'Esta contraseña aparece en filtraciones conocidas. Elige otra.',
        check_unavailable: 'Ahora no podemos revisar contraseñas. Inténtalo en un minuto.', too_many_requests: 'Demasiados intentos. Espera un minuto.',
        verification_failed: 'La verificación no pasó. Inténtalo otra vez.', link_invalid: 'Este enlace ya no es válido. Pide uno nuevo.',
        code_wrong: 'Ese código no funcionó. Usa el más reciente.', mfa_required: 'Escribe también el código de tu app de autenticación.',
        current_wrong: 'La contraseña actual no es correcta.', signed_out: 'Inicia sesión otra vez.', invalid_fields: 'Revisa los campos.',
        mfa_already_on: 'La verificación en 2 pasos ya está activa.', account_locked: 'Esta cuenta está bloqueada: se está revisando una solicitud para eliminarla.',
        not_allowed: 'No puedes hacer eso.', not_found: 'Eso ya no existe.', too_many: 'Llegaste al límite para esto. Inténtalo mañana.',
        already_active: 'Ese plan ya está activo para esa persona.', payments_off: 'Los pagos no están disponibles ahora.',
        no_account: 'No hay ninguna cuenta con ese correo. Revisa cómo está escrito.', network: 'No se pudo conectar con el servidor. Revisa tu conexión.', other: 'Algo salió mal. Inténtalo otra vez.' },
    },
  };

  var lang = 'en';
  try { lang = localStorage.getItem('lang') || ''; } catch (e) { lang = ''; }
  if (lang !== 'en' && lang !== 'es') lang = /^es\b/i.test(navigator.language || '') ? 'es' : 'en';
  var cfg = null, me = null, view = 'loading', ts = {}, factorId = null, idleTimer = null, members = [], links = [];
  var prices = [], mine = null;
  var $ = function (id) { return document.getElementById(id); };
  var all = function (s) { return Array.prototype.slice.call(document.querySelectorAll(s)); };
  var t = function (k) { return T[lang][k] || T.en[k] || k; };
  var errText = function (code) { return T[lang].errors[code] || T[lang].errors.other; };
  var EMAIL = /^[^@\s<>"]+@[^@\s<>"]+\.[^@\s<>"]+$/;

  // ------------------------------------------------------------ talking to the API
  function api(method, path, body) {
    var o = { method: method, credentials: 'include', headers: {} };
    if (body) { o.headers['content-type'] = 'application/json'; o.body = JSON.stringify(body); }
    return fetch(cfg.api + path, o).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) { return { ok: r.ok, status: r.status, data: j }; });
    }, function () { return { ok: false, status: 0, data: { error: 'network' } }; });
  }

  // ------------------------------------------------------------ Turnstile (Cloudflare's bot check)
  function loadTurnstile() {
    if (window.turnstile || $('ts-script')) return;
    var s = document.createElement('script');
    s.id = 'ts-script'; s.async = true; s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    s.onload = function () { renderTs(); };
    document.head.appendChild(s);
  }
  function renderTs() {
    var box = { signin: 'ts-signin', signup: 'ts-signup', forgot: 'ts-forgot', account: cfg && cfg.payments ? 'ts-pay' : null }[view];
    if (!box || !window.turnstile || !cfg) return;
    if (ts[box] !== undefined) { try { window.turnstile.reset(ts[box]); } catch (e) { /* re-render below */ } return; }
    ts[box] = window.turnstile.render('#' + box, { sitekey: cfg.turnstile, language: lang, theme: 'dark' });
  }
  function tsToken(box) {
    try { return ts[box] !== undefined ? window.turnstile.getResponse(ts[box]) || '' : ''; } catch (e) { return ''; }
  }
  function tsReset(box) { try { if (ts[box] !== undefined) window.turnstile.reset(ts[box]); } catch (e) { /* ignore */ } }

  // ------------------------------------------------------------ views
  function msg(text, bad) { var m = $('msg'); m.textContent = text || ''; m.className = 'msg' + (bad ? ' bad' : ''); m.hidden = !text; }
  function show(name, push) {
    view = name;
    all('main > section').forEach(function (s) { s.hidden = s.id !== 'v-' + name; });
    all('.err').forEach(function (e) { e.textContent = ''; });
    var path = { signin: '/signin', signup: '/signup', forgot: '/forgot', account: '/account' }[name];
    if (push && path && location.pathname !== path) history.pushState({ v: name }, '', path);
    if (name === 'signin' || name === 'signup' || name === 'forgot' || (name === 'account' && cfg && cfg.payments)) { loadTurnstile(); renderTs(); }
    if (name === 'account') startIdle(); else stopIdle();
  }
  function busy(form, on) { all('#' + form + ' button').forEach(function (b) { b.disabled = on; }); }
  function fail(errId, res) { $(errId).textContent = errText(res.data && res.data.error); }

  // ------------------------------------------------------------ my account
  function loadMe(note) {
    return api('GET', '/auth/me').then(function (res) {
      if (!res.ok) {
        me = null;
        if (res.data && res.data.error === 'account_locked') { showLocked(); return false; }
        if (view === 'account' || view === 'loading' || view === 'paydone') show('signin', true);
        return false;
      }
      me = res.data;
      if (me.lang && me.lang !== lang) setLang(me.lang, true);
      renderAccount(); show('account', true); if (note) msg(note);
      loadLists(); if (cfg.payments) loadPay();
      return true;
    });
  }
  function renderAccount() {
    if (!me) return;
    $('a-name').textContent = me.name || '';
    $('a-email').textContent = me.email || '';
    $('pr-name').value = me.name || '';
    $('pr-lang').value = me.lang === 'es' ? 'es' : 'en';
    $('m-state').textContent = me.mfa ? t('mfaIsOn') : t('mfaIsOff');
    $('m-on').hidden = !me.mfa; $('m-off').hidden = !!me.mfa;
    $('dt-code-box').hidden = !me.mfa;
    renderMembers(); renderLinks(); if (cfg && cfg.payments) renderPay();
    var ul = $('a-hist'); ul.textContent = '';
    (me.history || []).forEach(function (h) {
      var li = document.createElement('li'), when = new Date(h.at), a = document.createElement('span'), b = document.createElement('span');
      a.className = 't'; a.textContent = isNaN(when) ? '' : when.toLocaleString(lang, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      b.textContent = (T[lang].ev[h.event] || h.event) + (h.ok ? '' : ' · ' + t('failed')) + (h.country ? ' · ' + h.country : '');
      if (!h.ok) b.className = 'no';
      li.appendChild(a); li.appendChild(b); ul.appendChild(li);
    });
  }

  // ------------------------------------------------------------ step 7: members, links, my data
  function el(tag, text, cls) { var e = document.createElement(tag); if (text) e.textContent = text; if (cls) e.className = cls; return e; }
  function btn(label, fn, cls) { var b = el('button', label, cls || 'btn ghost'); b.type = 'button'; b.addEventListener('click', fn); return b; }
  function rights(x) { return ['view', 'manage', 'pay'].filter(function (k) { return x['can_' + k]; })
    .map(function (k) { return t('r' + k.charAt(0).toUpperCase() + k.slice(1)); }).join(', '); }
  function day(v) { var d = new Date(v); return isNaN(d) ? '' : d.toLocaleDateString(lang, { month: 'short', day: 'numeric' }); }
  function loadLists() {
    api('GET', '/auth/members').then(function (r) { if (r.ok) { members = r.data.items || []; renderMembers(); afterMembers(); } });
    api('GET', '/auth/links').then(function (r) { if (r.ok) { links = r.data.items || []; renderLinks(); } });
  }
  function renderMembers() {
    var ul = $('mem-list'); if (!ul) return; ul.textContent = '';
    if (!members.length) { ul.appendChild(el('li', t('noMembers'), 'hint')); return; }
    members.forEach(function (m) {
      var li = el('li'), who = el('span', m.name, 'who');
      var sub = [m.birth_year ? t('born') + ' ' + m.birth_year : '', m.email || ''].filter(Boolean).join(' · ');
      if (sub) who.appendChild(el('span', sub, 'sub'));
      li.appendChild(who);
      if (m.can_manage) {
        li.appendChild(btn(t('edit'), function () {
          $('me-id').value = m.id; $('me-name').value = m.name || ''; $('me-email').value = m.email || ''; $('me-year').value = m.birth_year || '';
          $('me-save').textContent = t('saveMember'); $('me-cancel').hidden = false; $('me-name').focus();
        }));
        li.appendChild(btn(t('remove'), function () {
          if (!window.confirm(t('confirmRemove'))) return;
          api('POST', '/auth/members/remove', { id: m.id }).then(function (r) { if (!r.ok) return fail('e-member', r); loadLists(); });
        }));
      }
      ul.appendChild(li);
    });
  }
  function afterMembers() { if (cfg && cfg.payments) renderPay(); }
  function resetMemberForm() { $('me-id').value = ''; $('me-name').value = ''; $('me-email').value = ''; $('me-year').value = '';
    $('me-save').textContent = t('addMember'); $('me-cancel').hidden = true; }
  function renderLinks() {
    var ul = $('link-list'); if (!ul) return; ul.textContent = '';
    if (!links.length) { ul.appendChild(el('li', t('noLinks'), 'hint')); return; }
    links.forEach(function (x) {
      var li = el('li'), who = el('span', '', 'who'), act = function (path, body) {
        return function () { api('POST', path, body).then(function (r) { if (!r.ok) return fail('e-invite', r); loadLists(); }); };
      };
      if (x.direction === 'in' && x.status === 'pending') {
        who.textContent = (x.name || '') + ' ' + t('invitedYou');
        who.appendChild(el('span', t('canYou') + ': ' + rights(x) + ' · ' + t('expires') + ' ' + day(x.expires_at), 'sub'));
        li.appendChild(who);
        li.appendChild(btn(t('accept'), act('/auth/links/respond', { id: x.id, accept: true }), 'btn'));
        li.appendChild(btn(t('decline'), act('/auth/links/respond', { id: x.id, accept: false })));
      } else if (x.status === 'pending') {
        who.textContent = t('invitePending');
        who.appendChild(el('span', rights(x) + ' · ' + t('expires') + ' ' + day(x.expires_at), 'sub'));
        li.appendChild(who);
        li.appendChild(btn(t('cancelInvite'), act('/auth/links/end', { id: x.id })));
      } else {
        who.textContent = x.name || '';
        who.appendChild(el('span', (x.direction === 'out' ? t('youCan') : t('canYou')) + ': ' + rights(x), 'sub'));
        li.appendChild(who);
        li.appendChild(btn(t('end'), act('/auth/links/end', { id: x.id })));
      }
      ul.appendChild(li);
    });
  }
  // ------------------------------------------------------------ Phase 8: payments (only when the app turns them on)
  // The page never handles money: it asks the API for a Stripe page and goes there. Access appears only after
  // Stripe's signed event reaches the API, never because this page was reached.
  function money(cents, cur) {
    try { return new Intl.NumberFormat(lang, { style: 'currency', currency: String(cur || 'usd').toUpperCase() }).format(cents / 100); }
    catch (e) { return (cents / 100).toFixed(2) + ' ' + String(cur || '').toUpperCase(); }
  }
  function whoFor(f) { if (f === 'me') return t('payMe'); var m = members.filter(function (x) { return x.id === f; })[0]; return m ? m.name : ''; }
  function loadPay() {
    $('pay-card').hidden = false;
    api('GET', '/auth/pay/prices').then(function (r) { if (r.ok) { prices = r.data.items || []; renderPay(); } else fail('e-pay', r); });
    api('GET', '/auth/pay/mine').then(function (r) { if (r.ok) { mine = r.data; renderPay(); } });
  }
  function renderPay() {
    if (!cfg || !cfg.payments || !$('pay-card')) return;
    var sel = $('pay-for'), keep = sel.value; sel.textContent = '';
    var o = el('option', t('payMe')); o.value = ''; sel.appendChild(o);
    members.filter(function (m) { return m.can_pay; }).forEach(function (m) { var x = el('option', m.name); x.value = m.id; sel.appendChild(x); });
    sel.value = keep; if (sel.value !== keep) sel.value = '';
    var pl = $('pay-products'); pl.textContent = '';
    prices.forEach(function (p) {
      var li = el('li'), who = el('span', p.name, 'who');
      who.appendChild(el('span', money(p.amount_cents, p.currency) + (p.interval === 'month' ? ' ' + t('payPerMonth') : p.interval === 'year' ? ' ' + t('payPerYear') : ''), 'sub'));
      li.appendChild(who);
      li.appendChild(btn(p.mode === 'subscription' ? t('paySubscribe') : t('payBuy'), function () { checkout(p.key); }, 'btn'));
      pl.appendChild(li);
    });
    var al = $('pay-access'); al.textContent = '';
    var acc = (mine && mine.access) || [];
    if (!acc.length) al.appendChild(el('li', t('payAccessNone'), 'hint'));
    acc.forEach(function (a) {
      // The product's name when the server sends it (the grant key is for code); a cancelled plan says it won't renew.
      var li = el('li'), who = el('span', a.product || a.grants, 'who');
      who.appendChild(el('span', t('payFor2') + ' ' + (a.for === 'me' ? t('payMe') : (a.name || '')) + ' · ' + (a.until ? t('payUntil') + ' ' + day(a.until) : t('payForever')) +
        (a.renews === false ? ' · ' + t('payNoRenew') : ''), 'sub'));
      li.appendChild(who); al.appendChild(li);
    });
    var hl = $('pay-history'); hl.textContent = '';
    var ps = (mine && mine.purchases) || [];
    if (!ps.length) hl.appendChild(el('li', t('payNone'), 'hint'));
    ps.forEach(function (p) {
      var li = el('li'), who = el('span', p.product, 'who');
      who.appendChild(el('span', day(p.at) + ' · ' + money(p.amount_cents, p.currency) + ' · ' + t('payFor2') + ' ' + (p.for === 'me' ? t('payMe') : whoFor(p.for)) +
        (p.refunded === 'full' ? ' · ' + t('payRefunded') : p.refunded === 'partial' ? ' · ' + t('payRefundedPart') : ''), 'sub'));
      li.appendChild(who); hl.appendChild(li);
    });
    $('pay-portal').hidden = !(mine && mine.has_billing);
  }
  // Only ever leave for Stripe's own pages.
  function goStripe(url, host) {
    var u; try { u = new URL(url); } catch (e) { return false; }
    if (u.protocol !== 'https:' || u.hostname !== host) return false;
    msg(t('payGoing')); window.location.assign(u.toString()); return true;
  }
  function checkout(key) {
    $('e-pay').textContent = '';
    var token = tsToken('ts-pay');
    if (!token) { $('e-pay').textContent = t('checkHuman'); return; }
    var body = { price: key, turnstile: token };
    if ($('pay-for').value) body.member = $('pay-for').value;
    all('#pay-products button').forEach(function (b) { b.disabled = true; });
    api('POST', '/auth/pay/checkout', body).then(function (r) {
      all('#pay-products button').forEach(function (b) { b.disabled = false; });
      tsReset('ts-pay');
      if (!r.ok) return fail('e-pay', r);
      if (!goStripe(r.data.url, 'checkout.stripe.com')) $('e-pay').textContent = errText('other');
    });
  }
  function portal() {
    api('POST', '/auth/pay/portal', {}).then(function (r) {
      if (!r.ok) return fail('e-pay', r);
      if (!goStripe(r.data.url, 'billing.stripe.com')) $('e-pay').textContent = errText('other');
    });
  }
  // Back from Stripe: wait for the signed event (via the API), never assume it.
  function payDone() {
    var r = new URLSearchParams(location.search).get('r') || '';
    history.replaceState(null, '', '/pay/done');
    show('paydone');
    var out = $('done-text'), tries = 0;
    out.textContent = t('doneWaiting');
    if (!/^[0-9a-f-]{36}$/.test(r)) { out.textContent = t('doneSlow'); return; }
    (function poll() {
      api('GET', '/auth/pay/mine').then(function (res) {
        if (res.status === 401) { show('signin', true); return; }
        var ok = res.ok && (res.data.purchases || []).some(function (p) { return p.id === r; });
        if (ok) { out.textContent = t('doneOk'); return; }
        if (++tries >= 20) { out.textContent = t('doneSlow'); return; }
        setTimeout(poll, 3000);
      });
    })();
  }

  function showLocked() {
    me = null; show('locked', false);
    var a = $('lk-contact'), c = cfg && cfg.support;
    a.textContent = c || ''; if (c) a.href = 'mailto:' + c; else a.removeAttribute('href');
  }
  function proof() {        // password (+ 2-step code) for download and delete
    var pw = $('dt-pw').value, code = $('dt-code').value.trim(), e = $('e-data');
    if (!pw) { e.textContent = t('needPassword'); return null; }
    var body = { password: pw };
    if (me && me.mfa) { if (!/^\d{6}$/.test(code)) { $('dt-code-box').hidden = false; e.textContent = t('needCode'); return null; } body.code = code; }
    return body;
  }

  // ------------------------------------------------------------ 30 minutes idle = signed out
  function startIdle() { stopIdle(); idleTimer = setTimeout(function () { signOut(t('idleOut')); }, 30 * 60 * 1000); }
  function stopIdle() { if (idleTimer) clearTimeout(idleTimer); idleTimer = null; }
  ['click', 'keydown', 'scroll', 'touchstart'].forEach(function (e) {
    document.addEventListener(e, function () { if (view === 'account') startIdle(); }, { passive: true });
  });
  function signOut(note) {
    return api('POST', '/auth/signout', {}).then(function () { me = null; show('signin', true); msg(note || t('signedOut')); });
  }

  // ------------------------------------------------------------ forms
  $('f-signin').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var email = $('si-email').value.trim(), pw = $('si-pw').value, tok = tsToken('ts-signin'), e = $('e-signin');
    if (!EMAIL.test(email)) { e.textContent = t('needEmail'); return; }
    if (!pw) { e.textContent = t('needPassword'); return; }
    if (!tok) { e.textContent = t('checkHuman'); return; }
    busy('f-signin', true);
    api('POST', '/auth/signin', { email: email, password: pw, turnstile: tok }).then(function (res) {
      busy('f-signin', false); tsReset('ts-signin'); $('si-pw').value = '';
      if (!res.ok) { if (res.data && res.data.error === 'account_locked') return showLocked(); return fail('e-signin', res); }
      msg('');
      if (res.data.mfa_required) { show('mfa'); $('mf-code').focus(); return; }
      loadMe();
    });
  });
  $('f-mfa').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var code = $('mf-code').value.trim();
    if (!/^\d{6}$/.test(code)) { $('e-mfa').textContent = t('needCode'); return; }
    busy('f-mfa', true);
    api('POST', '/auth/mfa/verify', { code: code }).then(function (res) {
      busy('f-mfa', false); $('mf-code').value = '';
      if (!res.ok) return fail('e-mfa', res);
      loadMe();
    });
  });
  $('f-signup').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var name = $('su-name').value.trim(), email = $('su-email').value.trim(), pw = $('su-pw').value, tok = tsToken('ts-signup'), e = $('e-signup');
    if (!name) { e.textContent = t('needName'); return; }
    if (!EMAIL.test(email)) { e.textContent = t('needEmail'); return; }
    if (pw.length < 12) { e.textContent = errText('password_length'); return; }
    if (!tok) { e.textContent = t('checkHuman'); return; }
    busy('f-signup', true);
    api('POST', '/auth/signup', { name: name, email: email, password: pw, lang: lang, turnstile: tok }).then(function (res) {
      busy('f-signup', false); tsReset('ts-signup');
      if (!res.ok) return fail('e-signup', res);
      $('su-pw').value = ''; show('check');
    });
  });
  $('f-forgot').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var email = $('fo-email').value.trim(), tok = tsToken('ts-forgot'), e = $('e-forgot');
    if (!EMAIL.test(email)) { e.textContent = t('needEmail'); return; }
    if (!tok) { e.textContent = t('checkHuman'); return; }
    busy('f-forgot', true);
    api('POST', '/auth/password/forgot', { email: email, turnstile: tok }).then(function (res) {
      busy('f-forgot', false); tsReset('ts-forgot');
      if (!res.ok) return fail('e-forgot', res);
      show('check');
    });
  });
  $('f-reset').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var pw = $('re-pw').value, pw2 = $('re-pw2').value, code = $('re-code').value.trim(), e = $('e-reset');
    if (pw.length < 12) { e.textContent = errText('password_length'); return; }
    if (pw !== pw2) { e.textContent = t('repeatMismatch'); return; }
    var body = { password: pw };
    if (!$('re-code-box').hidden) { if (!/^\d{6}$/.test(code)) { e.textContent = t('needCode'); return; } body.code = code; }
    busy('f-reset', true);
    api('POST', '/auth/password/reset', body).then(function (res) {
      busy('f-reset', false);
      if (!res.ok) {
        if (res.data && res.data.error === 'mfa_required') $('re-code-box').hidden = false;
        if (res.data && res.data.error === 'link_invalid') { show('forgot', true); msg(errText('link_invalid'), true); return; }
        return fail('e-reset', res);
      }
      $('re-pw').value = ''; $('re-pw2').value = ''; $('re-code').value = '';
      show('signin', true); msg(t('resetDone'));
    });
  });
  $('f-profile').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var name = $('pr-name').value.trim(), l = $('pr-lang').value;
    if (!name) { $('e-profile').textContent = t('needName'); return; }
    api('POST', '/auth/me', { name: name, lang: l }).then(function (res) {
      if (!res.ok) { if (res.status === 401) return show('signin', true); return fail('e-profile', res); }
      setLang(l, true); loadMe(t('saved'));
    });
  });
  $('f-change').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var cur = $('ch-cur').value, pw = $('ch-new').value;
    if (!cur) { $('e-change').textContent = t('needPassword'); return; }
    if (pw.length < 12) { $('e-change').textContent = errText('password_length'); return; }
    busy('f-change', true);
    api('POST', '/auth/password/change', { current: cur, password: pw }).then(function (res) {
      busy('f-change', false); $('ch-cur').value = ''; $('ch-new').value = '';
      if (!res.ok) { if (res.status === 401 && res.data.error === 'signed_out') return show('signin', true); return fail('e-change', res); }
      loadMe(t('changed'));
    });
  });
  $('m-start').addEventListener('click', function () {
    api('POST', '/auth/mfa/enroll', {}).then(function (res) {
      if (!res.ok) return fail('e-mfa2', res);
      factorId = res.data.factor_id;
      if (typeof res.data.qr_code === 'string' && res.data.qr_code.indexOf('data:image/svg+xml') === 0) $('m-qr').src = res.data.qr_code;
      $('m-secret').textContent = res.data.secret || '';
      $('m-setup').hidden = false; $('m-start').hidden = true; $('m-code1').focus();
    });
  });
  $('m-confirm').addEventListener('click', function () {
    var code = $('m-code1').value.trim();
    if (!/^\d{6}$/.test(code)) { $('e-mfa2').textContent = t('needCode'); return; }
    api('POST', '/auth/mfa/enroll/verify', { factor_id: factorId, code: code }).then(function (res) {
      $('m-code1').value = '';
      if (!res.ok) return fail('e-mfa2', res);
      $('m-setup').hidden = true; $('m-start').hidden = false; $('m-qr').removeAttribute('src'); $('m-secret').textContent = '';
      loadMe(t('mfaNowOn'));
    });
  });
  $('m-disable').addEventListener('click', function () {
    var code = $('m-code2').value.trim();
    if (!/^\d{6}$/.test(code)) { $('e-mfa2').textContent = t('needCode'); return; }
    api('POST', '/auth/mfa/disable', { code: code }).then(function (res) {
      $('m-code2').value = '';
      if (!res.ok) return fail('e-mfa2', res);
      loadMe(t('mfaNowOff'));
    });
  });
  $('f-member').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var id = $('me-id').value, name = $('me-name').value.trim(), email = $('me-email').value.trim(), y = $('me-year').value.trim(), e = $('e-member');
    if (!name) { e.textContent = t('needName'); return; }
    if (email && !EMAIL.test(email)) { e.textContent = t('needEmail'); return; }
    if (y && !/^\d{4}$/.test(y)) { e.textContent = errText('invalid_fields'); return; }
    var body = { name: name, email: email || null, birth_year: y ? Number(y) : null };
    if (id) body.id = id;
    busy('f-member', true);
    api('POST', id ? '/auth/members/update' : '/auth/members/add', body).then(function (r) {
      busy('f-member', false);
      if (!r.ok) { if (r.status === 401) return show('signin', true); return fail('e-member', r); }
      e.textContent = ''; resetMemberForm(); loadLists(); msg(t('saved'));
    });
  });
  $('me-cancel').addEventListener('click', function () { resetMemberForm(); });
  $('f-invite').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var email = $('in-email').value.trim(), v = $('in-view').checked, m = $('in-manage').checked, p = $('in-pay').checked, e = $('e-invite');
    if (!EMAIL.test(email)) { e.textContent = t('needEmail'); return; }
    if (!v && !m && !p) { e.textContent = t('needRight'); return; }
    busy('f-invite', true);
    api('POST', '/auth/links/invite', { email: email, view: v, manage: m, pay: p }).then(function (r) {
      busy('f-invite', false);
      if (!r.ok) { if (r.status === 401) return show('signin', true); return fail('e-invite', r); }
      e.textContent = ''; $('in-email').value = ''; msg(t('inviteSent')); loadLists();
    });
  });
  $('dt-export').addEventListener('click', function () {
    var body = proof(); if (!body) return;
    api('POST', '/auth/export', body).then(function (r) {
      $('dt-pw').value = ''; $('dt-code').value = '';
      if (!r.ok) { if (r.data && r.data.error === 'mfa_required') $('dt-code-box').hidden = false; return fail('e-data', r); }
      var blob = new Blob([JSON.stringify(r.data, null, 2)], { type: 'application/json' });
      var a = document.createElement('a'), url = URL.createObjectURL(blob);
      a.href = url; a.download = 'my-data.json'; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
      $('e-data').textContent = ''; msg(t('downloaded'));
    });
  });
  $('dt-delete').addEventListener('click', function () {
    if (!$('dt-sure').checked) { $('e-data').textContent = t('needSure'); return; }
    var body = proof(); if (!body) return;
    api('POST', '/auth/delete', body).then(function (r) {
      $('dt-pw').value = ''; $('dt-code').value = '';
      if (!r.ok) { if (r.data && r.data.error === 'mfa_required') $('dt-code-box').hidden = false; return fail('e-data', r); }
      $('dt-sure').checked = false; showLocked();
    });
  });
  $('signout').addEventListener('click', function () { signOut(); });
  $('pay-portal').addEventListener('click', function () { portal(); });
  // A full page load of /account: works even if the session ended while the person was on Stripe (then: sign in).
  $('done-back').addEventListener('click', function () { window.location.assign('/account'); });
  all('[data-go]').forEach(function (a) {
    a.addEventListener('click', function (ev) { ev.preventDefault(); msg(''); show(a.getAttribute('data-go'), true); });
  });
  window.addEventListener('popstate', function () { route(); });

  // ------------------------------------------------------------ language
  function setLang(l, quiet) {
    lang = l === 'es' ? 'es' : 'en';
    try { localStorage.setItem('lang', lang); } catch (e) { /* private mode */ }
    document.documentElement.lang = lang;
    all('[data-i]').forEach(function (e) { e.textContent = t(e.getAttribute('data-i')); });
    all('.lang button').forEach(function (b) { b.classList.toggle('on', b.getAttribute('data-l') === lang); });
    document.title = t('app');
    renderAccount();
    if (!quiet && me) api('POST', '/auth/me', { lang: lang });
  }
  all('.lang button').forEach(function (b) { b.addEventListener('click', function () { setLang(b.getAttribute('data-l')); }); });

  // ------------------------------------------------------------ start
  function route() {
    var p = location.pathname;
    if (p === '/auth/confirm') {
      var q = new URLSearchParams(location.search), token = q.get('token_hash'), type = q.get('type');
      history.replaceState(null, '', '/');                     // the one-time token leaves the address bar
      if (!token || (type !== 'email' && type !== 'recovery')) { show('forgot'); msg(errText('link_invalid'), true); return; }
      api('POST', '/auth/confirm', { token_hash: token, type: type }).then(function (res) {
        if (!res.ok) { show(type === 'recovery' ? 'forgot' : 'signin', true); msg(errText('link_invalid'), true); return; }
        if (res.data.reset) { show('reset'); $('re-code-box').hidden = true; return; }
        loadMe(t('confirmed'));
      });
      return;
    }
    if (p === '/pay/done') { if (!cfg.payments) { history.replaceState(null, '', '/'); return route(); } return payDone(); }
    if (p === '/signup') return show('signup');
    if (p === '/forgot') return show('forgot');
    loadMe().then(function (ok) {
      if (!ok && p !== '/signin') show('signin', true);
      if (ok && p === '/pay' && cfg.payments) { history.replaceState(null, '', '/account'); $('pay-card').scrollIntoView(); }
    });
  }
  setLang(lang, true);
  fetch('/config.json', { credentials: 'omit' }).then(function (r) { return r.json(); }).then(function (c) {
    cfg = c; route();
  }, function () { show('signin'); msg(errText('network'), true); });
})();
