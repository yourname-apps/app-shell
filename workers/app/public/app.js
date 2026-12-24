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
      historyTitle: 'Recent activity', signout: 'Sign out', saved: 'Saved.',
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
        mfa_already_on: '2-step sign-in is already on.', network: 'Could not reach the server. Check your connection.', other: 'Something went wrong. Please try again.' },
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
      historyTitle: 'Actividad reciente', signout: 'Cerrar sesión', saved: 'Guardado.',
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
        mfa_already_on: 'La verificación en 2 pasos ya está activa.', network: 'No se pudo conectar con el servidor. Revisa tu conexión.', other: 'Algo salió mal. Inténtalo otra vez.' },
    },
  };

  var lang = 'en';
  try { lang = localStorage.getItem('lang') || ''; } catch (e) { lang = ''; }
  if (lang !== 'en' && lang !== 'es') lang = /^es\b/i.test(navigator.language || '') ? 'es' : 'en';
  var cfg = null, me = null, view = 'loading', ts = {}, factorId = null, idleTimer = null;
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
    var box = { signin: 'ts-signin', signup: 'ts-signup', forgot: 'ts-forgot' }[view];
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
    if (name === 'signin' || name === 'signup' || name === 'forgot') { loadTurnstile(); renderTs(); }
    if (name === 'account') startIdle(); else stopIdle();
  }
  function busy(form, on) { all('#' + form + ' button').forEach(function (b) { b.disabled = on; }); }
  function fail(errId, res) { $(errId).textContent = errText(res.data && res.data.error); }

  // ------------------------------------------------------------ my account
  function loadMe(note) {
    return api('GET', '/auth/me').then(function (res) {
      if (!res.ok) { me = null; if (view === 'account' || view === 'loading') show('signin', true); return false; }
      me = res.data;
      if (me.lang && me.lang !== lang) setLang(me.lang, true);
      renderAccount(); show('account', true); if (note) msg(note);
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
    var ul = $('a-hist'); ul.textContent = '';
    (me.history || []).forEach(function (h) {
      var li = document.createElement('li'), when = new Date(h.at), a = document.createElement('span'), b = document.createElement('span');
      a.className = 't'; a.textContent = isNaN(when) ? '' : when.toLocaleString(lang, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
      b.textContent = (T[lang].ev[h.event] || h.event) + (h.ok ? '' : ' · ' + t('failed')) + (h.country ? ' · ' + h.country : '');
      if (!h.ok) b.className = 'no';
      li.appendChild(a); li.appendChild(b); ul.appendChild(li);
    });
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
      if (!res.ok) return fail('e-signin', res);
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
  $('signout').addEventListener('click', function () { signOut(); });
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
    if (p === '/signup') return show('signup');
    if (p === '/forgot') return show('forgot');
    loadMe().then(function (ok) { if (!ok && p !== '/signin') show('signin', true); });
  }
  setLang(lang, true);
  fetch('/config.json', { credentials: 'omit' }).then(function (r) { return r.json(); }).then(function (c) {
    cfg = c; route();
  }, function () { show('signin'); msg(errText('network'), true); });
})();
