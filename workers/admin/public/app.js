// Admin kit page script. Safety rules for this file:
//  - every value from the server is shown with textContent (never as HTML; the page's
//    Trusted Types rule makes the browser refuse HTML-from-text anyway);
//  - it talks only to this site's own /api (the page's CSP allows nothing else);
//  - it decides nothing: greyed-out controls are a hint, the database refuses either way.
'use strict';
(function () {
  var TXT = {
    en: {
      people: 'People', roles: 'Roles', activity: 'AI activity', signout: 'Sign out',
      remind: 'Adding or removing someone? Also update the Access group (staff or staff-admins) in Cloudflare Zero Trust.',
      name: 'Name', email: 'Email', add: '+ Add person', search: 'Search people', you: 'you',
      active: 'active', inactive: 'deactivated', owner: 'owner', admin: 'admin',
      newrole: '+ New role', roleid: 'role id (e.g. front_desk)', labelen: 'Name in English', labeles: 'Name in Spanish',
      save: 'Save', table: 'Table', read: 'Read', addc: 'Add', edit: 'Edit', del: 'Delete',
      hint: 'Changes save instantly. A faded switch means the AI may never delete rows in that table.',
      ownerNote: 'The owner role always sees every table. Nothing to set here.',
      adminNote: 'Only an owner can change what admins can do.',
      holdNote: 'You hold this role, so only an owner can change it.',
      newNote: 'Choose an id (lower-case letters, digits, _) and a name in both languages.',
      editNote: 'Change the names, or set what this role may do on each table.',
      noTables: 'No AI tables yet. An app adds them in its migrations.',
      delRole: 'Delete this role', sure: 'Click again to delete it',
      refresh: 'Refresh', when: 'When', who: 'Who', what: 'What', res: 'Result', ok: 'OK', refused: 'Refused',
      unknown: 'unknown sign-in', noActivity: 'No AI activity yet.',
      testsTitle: 'Tests (only to your own address)', testEmail: 'Send me a test email', testFail: 'Run a job that fails',
      testEmailOk: 'Queued. The test email should arrive in a minute or two (check Spam the first time).',
      testFailOk: 'Queued. It will fail and retry for about 3 minutes, then an alert email goes to the alert address.',
      saved: '✓ Saved', loading: 'Loading…',
      expired: 'Your sign-in has ended. Reload the page to sign in again.',
      failed: 'Could not reach the server. Check your connection and try again.',
      needName: 'Enter a name.', needEmail: 'Enter a valid email.',
      needId: 'Use 2 to 40 lower-case letters, digits or _, starting with a letter.',
      needLabels: 'Enter a name in both languages.',
      onlyOwner: 'Only an owner may change owners and admins.', notSelf: 'You cannot change your own access.',
      deletes: 'Delete requests', delNote: 'A request locks the account at once. Restore is possible only in the first 3 days; Delete only after them. Requests left 30 days are deleted automatically.',
      asked: 'Asked', auto: 'Auto-delete', restore: 'Restore', deleteNow: 'Delete now', confirmDelete: 'Delete this account for good? Only the name and email stay, for 2 years.',
      archiveTitle: 'Deleted (name and email only, kept 2 years; admins only)', deletedOn: 'Deleted', purge: 'Forgotten on',
      noRequests: 'No requests waiting.', noArchive: 'Nobody deleted yet.', restored: 'Restored. The customer was emailed.', deletedDone: 'Deleted. The customer was emailed.',
      payments: 'Payments', payNote: 'Read only. Customers pay on Stripe’s pages; refunds are made in the Stripe dashboard. Access changes only when Stripe’s signed event arrives.',
      recent: 'Recent', kind: 'Kind', product: 'Product', customer: 'Customer', amount: 'Amount', pricesTitle: 'Price list', priceKey: 'Key (e.g. sample_plan)',
      grants: 'Unlocks', active: 'Active', stripePrice: 'Stripe price id (price_…)', amountPh: 'Amount, e.g. 5.00', eventsTitle: 'Last Stripe events',
      last30: 'Last 30 days', activeSubs: 'Active plans', noPayments: 'No payments yet.', noPrices: 'No prices yet.', priceSaved: 'Price saved.',
      kinds: { payment: 'payment', invoice: 'plan payment', refund: 'refund', dispute: 'dispute' }, yes: 'yes', no: 'no',
    },
    es: {
      people: 'Personas', roles: 'Roles', activity: 'Actividad IA', signout: 'Cerrar sesión',
      remind: '¿Añades o quitas a alguien? Actualiza también el grupo de Access (staff o staff-admins) en Cloudflare Zero Trust.',
      name: 'Nombre', email: 'Correo', add: '+ Añadir persona', search: 'Buscar personas', you: 'tú',
      active: 'activo', inactive: 'desactivado', owner: 'propietario', admin: 'admin',
      newrole: '+ Nuevo rol', roleid: 'id del rol (p. ej. front_desk)', labelen: 'Nombre en inglés', labeles: 'Nombre en español',
      save: 'Guardar', table: 'Tabla', read: 'Leer', addc: 'Añadir', edit: 'Editar', del: 'Borrar',
      hint: 'Los cambios se guardan al instante. Un interruptor apagado significa que la IA nunca puede borrar filas de esa tabla.',
      ownerNote: 'El rol propietario siempre ve todas las tablas. Aquí no hay nada que configurar.',
      adminNote: 'Solo un propietario puede cambiar lo que pueden hacer los administradores.',
      holdNote: 'Tienes este rol, así que solo un propietario puede cambiarlo.',
      newNote: 'Elige un id (minúsculas, números, _) y un nombre en los dos idiomas.',
      editNote: 'Cambia los nombres o define qué puede hacer este rol en cada tabla.',
      noTables: 'Aún no hay tablas para la IA. Cada app las añade en sus migraciones.',
      delRole: 'Borrar este rol', sure: 'Haz clic otra vez para borrarlo',
      refresh: 'Actualizar', when: 'Cuándo', who: 'Quién', what: 'Qué', res: 'Resultado', ok: 'OK', refused: 'Rechazado',
      unknown: 'inicio de sesión desconocido', noActivity: 'Aún no hay actividad de IA.',
      testsTitle: 'Pruebas (solo a tu propio correo)', testEmail: 'Envíame un correo de prueba', testFail: 'Ejecutar una tarea que falla',
      testEmailOk: 'En cola. El correo de prueba debería llegar en un minuto o dos (la primera vez revisa Spam).',
      testFailOk: 'En cola. Fallará y se reintentará durante unos 3 minutos; luego llegará un correo de alerta a la dirección de alertas.',
      saved: '✓ Guardado', loading: 'Cargando…',
      expired: 'Tu sesión ha terminado. Recarga la página para volver a entrar.',
      failed: 'No se pudo conectar con el servidor. Revisa tu conexión e inténtalo otra vez.',
      needName: 'Escribe un nombre.', needEmail: 'Escribe un correo válido.',
      needId: 'Usa de 2 a 40 minúsculas, números o _, empezando por una letra.',
      needLabels: 'Escribe un nombre en los dos idiomas.',
      onlyOwner: 'Solo un propietario puede cambiar propietarios y administradores.', notSelf: 'No puedes cambiar tu propio acceso.',
      deletes: 'Solicitudes de eliminación', delNote: 'Una solicitud bloquea la cuenta al instante. Restablecer solo es posible en los primeros 3 días; Eliminar, solo después. Las solicitudes con 30 días se eliminan automáticamente.',
      asked: 'Pedida', auto: 'Se elimina sola', restore: 'Restablecer', deleteNow: 'Eliminar ahora', confirmDelete: '¿Eliminar esta cuenta para siempre? Solo quedan el nombre y el correo, durante 2 años.',
      archiveTitle: 'Eliminadas (solo nombre y correo, 2 años; solo administradores)', deletedOn: 'Eliminada', purge: 'Se olvida el',
      noRequests: 'No hay solicitudes pendientes.', noArchive: 'Todavía no se eliminó a nadie.', restored: 'Restablecida. Se avisó al cliente por correo.', deletedDone: 'Eliminada. Se avisó al cliente por correo.',
      payments: 'Pagos', payNote: 'Solo lectura. Los clientes pagan en las páginas de Stripe; los reembolsos se hacen en el panel de Stripe. El acceso cambia solo cuando llega el evento firmado de Stripe.',
      recent: 'Recientes', kind: 'Tipo', product: 'Producto', customer: 'Cliente', amount: 'Importe', pricesTitle: 'Lista de precios', priceKey: 'Clave (ej. sample_plan)',
      grants: 'Desbloquea', active: 'Activo', stripePrice: 'Id de precio de Stripe (price_…)', amountPh: 'Importe, ej. 5.00', eventsTitle: 'Últimos eventos de Stripe',
      last30: 'Últimos 30 días', activeSubs: 'Planes activos', noPayments: 'Todavía no hay pagos.', noPrices: 'Todavía no hay precios.', priceSaved: 'Precio guardado.',
      kinds: { payment: 'pago', invoice: 'pago de plan', refund: 'reembolso', dispute: 'disputa' }, yes: 'sí', no: 'no',
    },
  };
  // Spanish for the database's most common refusals (anything else is shown as the server sent it).
  var ES_ERR = [
    [/only an owner/i, 'Solo un propietario puede hacer esto.'],
    [/your own roles|yourself/i, 'No puedes cambiar tu propio acceso.'],
    [/last active owner/i, 'No se puede quitar al último propietario activo.'],
    [/role you hold/i, 'No puedes cambiar un rol que tienes.'],
    [/built-in roles/i, 'Los roles integrados no se pueden cambiar.'],
    [/never be deleted by the AI/i, 'La IA nunca puede borrar filas de esa tabla.'],
    [/already exists/i, 'Eso ya existe.'],
    [/allowed format|missing/i, 'Un valor falta o no tiene el formato correcto.'],
    [/too many requests/i, 'Demasiadas peticiones. Espera un minuto.'],
    [/restore window has passed/i, 'Ya pasaron los 3 días para restablecer.'],
    [/restore window is still open/i, 'Todavía no pasaron los 3 días para restablecer.'],
    [/no such request/i, 'Esa solicitud ya no existe.'],
  ];

  var lang = 'en';
  try { lang = localStorage.getItem('lang') || ''; } catch (e) { lang = ''; }
  if (lang !== 'en' && lang !== 'es') lang = /^es\b/i.test(navigator.language || '') ? 'es' : 'en';
  var data = null, role = null, tab = 'people', deleteArmed = false;

  var $ = function (id) { return document.getElementById(id); };
  var all = function (sel) { return Array.prototype.slice.call(document.querySelectorAll(sel)); };
  var t = function (k) { return TXT[lang][k] || TXT.en[k] || k; };
  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  };
  var errText = function (msg) {
    msg = String(msg || '');
    if (lang === 'es') for (var i = 0; i < ES_ERR.length; i++) if (ES_ERR[i][0].test(msg)) return ES_ERR[i][1];
    return msg;
  };
  var roleLabel = function (r) { return lang === 'es' ? r.label_es : r.label_en; };

  // ------------------------------------------------------------ talking to the server
  function call(method, path, body) {
    var opts = { method: method, credentials: 'same-origin', headers: {} };
    if (body) { opts.headers['content-type'] = 'application/json'; opts.body = JSON.stringify(body); }
    return fetch(path, opts).then(function (r) {
      var type = r.headers.get('content-type') || '';
      // Access sends its own sign-in page (not JSON) once the session ends.
      if (r.status === 401 || type.indexOf('application/json') !== 0) { showError(t('expired')); return { ok: false, status: 401, error: t('expired') }; }
      return r.json().then(function (j) { return { ok: r.ok, status: r.status, data: j, error: r.ok ? null : errText(j && j.error) }; });
    }, function () { showError(t('failed')); return { ok: false, status: 0, error: t('failed') }; });
  }
  function showError(msg) { var e = $('err'); e.textContent = msg; e.hidden = !msg; }

  // ------------------------------------------------------------ small effects
  var toastTimer;
  function toast(msg, warn) {
    var e = $('toast'); e.textContent = msg; e.className = 'toast show' + (warn ? ' warn' : '');
    clearTimeout(toastTimer); toastTimer = setTimeout(function () { e.className = 'toast'; }, warn ? 3500 : 1500);
  }
  function burst(ev) {
    if (!ev || !ev.clientX || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    var colors = ['#2dd4bf', '#5eead4', '#99f6e4', '#a5b4fc'];
    for (var i = 0; i < 10; i++) {
      var d = el('i', 'burst'), a = i * 36 * Math.PI / 180;
      d.style.left = ev.clientX + 'px'; d.style.top = ev.clientY + 'px'; d.style.background = colors[i % 4];
      d.style.setProperty('--x', Math.cos(a) * 28 + 'px'); d.style.setProperty('--y', Math.sin(a) * 28 + 'px');
      document.body.appendChild(d); setTimeout(function (x) { x.remove(); }, 650, d);
    }
  }
  function pill() {
    var on = document.querySelector('.tab.on'), p = $('pill');
    if (on) { p.style.left = on.offsetLeft + 'px'; p.style.width = on.offsetWidth + 'px'; }
  }
  function done(res, ev) {
    if (res.ok) { toast(t('saved')); burst(ev); return load(); }
    if (res.status !== 401 && res.status !== 0) toast(res.error || t('failed'), true);
    return load();
  }
  function switchEl(on, locked, label, onClick) {
    var s = el('button', 'sw' + (on ? ' on' : '') + (locked ? ' lock' : ''));
    s.type = 'button'; s.setAttribute('role', 'switch'); s.setAttribute('aria-checked', on ? 'true' : 'false');
    s.setAttribute('aria-label', label);
    s.addEventListener('click', function (ev) { if (locked) return; onClick(ev); });
    return s;
  }

  // ------------------------------------------------------------ People
  function isProtected(s) { return s.roles.indexOf('owner') >= 0 || s.roles.indexOf('admin') >= 0; }
  function renderPeople() {
    var list = $('staffList'); list.textContent = '';
    if (!data) return;
    var me = data.me, q = $('search').value.trim().toLowerCase(), n = 0;
    data.staff.forEach(function (s) {
      if (q && (s.name + ' ' + s.email).toLowerCase().indexOf(q) < 0) return;
      var self = s.id === me.id, guarded = isProtected(s) && !me.owner;
      var c = el('div', 'card' + (s.active ? '' : ' off'));
      c.style.animationDelay = Math.min(n++ * 0.05, 0.5) + 's';
      c.appendChild(el('div', 'av', (s.name || '?').trim().charAt(0).toUpperCase()));
      var who = el('div', 'who'); who.appendChild(el('div', 'nm', s.name)); who.appendChild(el('div', 'em', s.email)); c.appendChild(who);
      var chips = el('div', 'chips');
      data.roles.forEach(function (r) {
        var has = s.roles.indexOf(r.id) >= 0, lock = self || guarded || ((r.id === 'owner' || r.id === 'admin') && !me.owner);
        var ch = el('button', 'chip' + (has ? ' on' : '') + (r.id === 'owner' ? ' owner' : '') + (lock ? ' lock' : ''), roleLabel(r));
        ch.type = 'button'; ch.setAttribute('aria-pressed', has ? 'true' : 'false');
        ch.addEventListener('click', function (ev) {
          if (lock) return toast(self ? t('notSelf') : t('onlyOwner'), true);
          call('POST', '/api/staff/role', { staff: s.id, role: r.id, on: !has }).then(function (res) { done(res, ev); });
        });
        chips.appendChild(ch);
      });
      c.appendChild(chips);
      c.appendChild(el('span', 'st', self ? t('you') : (s.active ? t('active') : t('inactive'))));
      if (!self) {
        c.appendChild(switchEl(s.active, guarded, s.name + ': ' + t('active'), function (ev) {
          call('POST', '/api/staff/update', { staff: s.id, active: !s.active }).then(function (res) { done(res, ev); });
        }));
      }
      list.appendChild(c);
    });
  }
  $('search').addEventListener('input', renderPeople);
  $('addForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var name = $('addName').value.trim(), email = $('addEmail').value.trim().toLowerCase(), err = $('addErr');
    if (!name || name.length > 100) { err.textContent = t('needName'); return; }
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email) || email.length > 254) { err.textContent = t('needEmail'); return; }
    err.textContent = '';
    call('POST', '/api/staff/add', { name: name, email: email }).then(function (res) {
      if (res.ok) { $('addName').value = ''; $('addEmail').value = ''; }
      else if (res.status) err.textContent = res.error;
      done(res, null);
    });
  });
  ['addName', 'addEmail'].forEach(function (id) { $(id).addEventListener('input', function () { $('addErr').textContent = ''; }); });

  // ------------------------------------------------------------ Roles
  function renderRoles() {
    var list = $('roleList'); list.textContent = '';
    if (!data) return;
    if (role !== '' && !data.roles.some(function (r) { return r.id === role; })) role = data.roles.length ? data.roles[0].id : '';
    data.roles.forEach(function (r) {
      var b = el('button', 'rb' + (r.id === role ? ' on' : ''), roleLabel(r));
      b.type = 'button'; b.addEventListener('click', function () { role = r.id; deleteArmed = false; renderRoles(); });
      list.appendChild(b);
    });
    var nb = el('button', 'rb new' + (role === '' ? ' on' : ''), t('newrole'));
    nb.type = 'button'; nb.addEventListener('click', function () { role = ''; deleteArmed = false; renderRoles(); });
    list.appendChild(nb);

    var me = data.me, r = data.roles.filter(function (x) { return x.id === role; })[0];
    var custom = !r || !r.built_in, form = $('roleForm');
    form.hidden = !custom; $('roleErr').textContent = '';
    $('roleId').value = r ? r.id : ''; $('roleId').disabled = !!r;
    $('roleEn').value = r ? r.label_en : ''; $('roleEs').value = r ? r.label_es : '';
    var holds = r && data.staff.some(function (s) { return s.id === me.id && s.roles.indexOf(r.id) >= 0; });
    var locked = !r || r.id === 'owner' || (r.id === 'admin' && !me.owner) || (holds && !me.owner);
    $('roleNote').textContent = !r ? t('newNote') : r.id === 'owner' ? t('ownerNote')
      : (r.id === 'admin' && !me.owner) ? t('adminNote') : (holds && !me.owner) ? t('holdNote') : custom ? t('editNote') : '';
    $('grantPanel').hidden = !r;
    var del = $('roleDelete');
    del.hidden = !(r && custom); del.textContent = deleteArmed ? t('sure') : t('delRole'); del.className = 'danger' + (deleteArmed ? ' sure' : '');

    var rows = $('grantRows'); rows.textContent = '';
    if (!r) return;
    if (!data.ai_tables.length) {
      var tr0 = el('tr'), td0 = el('td', 'empty', t('noTables')); td0.colSpan = 5; tr0.appendChild(td0); rows.appendChild(tr0); return;
    }
    data.ai_tables.forEach(function (tb) {
      var g = r.grants.filter(function (x) { return x.table === tb.table; })[0] || { read: false, add: false, edit: false, delete: false };
      if (r.id === 'owner') g = { read: true, add: true, edit: true, delete: tb.can_delete };
      var tr = el('tr'), name = el('td'); name.appendChild(el('span', null, tb.table)); name.appendChild(el('span', 'desc', tb.description)); tr.appendChild(name);
      ['read', 'add', 'edit', 'delete'].forEach(function (k) {
        var td = el('td', 'c'), lock = locked || (k === 'delete' && !tb.can_delete);
        td.appendChild(switchEl(!!g[k], lock, tb.table + ': ' + t(k === 'add' ? 'addc' : k === 'delete' ? 'del' : k), function (ev) {
          var next = { read: g.read, add: g.add, edit: g.edit, delete: g.delete };
          next[k] = !g[k];
          if (k === 'read' && !next.read) { next.add = next.edit = next.delete = false; }   // writing needs reading
          if (k !== 'read' && next[k]) next.read = true;
          call('POST', '/api/grant', { role: r.id, table: tb.table, read: next.read, add: next.add, edit: next.edit, delete: next.delete })
            .then(function (res) { done(res, ev); });
        }));
        tr.appendChild(td);
      });
      rows.appendChild(tr);
    });
  }
  $('roleForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var id = $('roleId').value.trim(), en = $('roleEn').value.trim(), es = $('roleEs').value.trim(), err = $('roleErr');
    if (!/^[a-z][a-z0-9_]{1,39}$/.test(id)) { err.textContent = t('needId'); return; }
    if (!en || !es || en.length > 60 || es.length > 60) { err.textContent = t('needLabels'); return; }
    err.textContent = '';
    call('POST', '/api/role/save', { role: id, label_en: en, label_es: es }).then(function (res) {
      if (res.ok) role = id; else if (res.status) err.textContent = res.error;
      done(res, null);
    });
  });
  ['roleId', 'roleEn', 'roleEs'].forEach(function (id) { $(id).addEventListener('input', function () { $('roleErr').textContent = ''; }); });
  $('roleDelete').addEventListener('click', function () {
    if (!deleteArmed) { deleteArmed = true; renderRoles(); return; }
    deleteArmed = false;
    call('POST', '/api/role/delete', { role: role }).then(function (res) { if (res.ok) role = null; done(res, null); });
  });

  // ------------------------------------------------------------ AI activity
  function loadActivity() {
    return call('GET', '/api/activity?limit=50').then(function (res) {
      var rows = $('actRows'); rows.textContent = '';
      if (!res.ok) return;
      if (!res.data.length) { var tr0 = el('tr'), td0 = el('td', 'empty', t('noActivity')); td0.colSpan = 4; tr0.appendChild(td0); rows.appendChild(tr0); return; }
      res.data.forEach(function (a) {
        var tr = el('tr'), when = new Date(a.at);
        tr.appendChild(el('td', 't', isNaN(when) ? '' : when.toLocaleString(lang === 'es' ? 'es' : 'en', { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })));
        tr.appendChild(el('td', null, a.who || (a.tool === 'refused' ? t('unknown') : '—')));
        tr.appendChild(el('td', null, a.tool + (a.table ? ' · ' + a.table : '')));
        tr.appendChild(el('td', a.ok ? 'ok' : 'no', a.ok ? t('ok') : t('refused') + (a.error ? ': ' + String(a.error).replace(/^Refused:\s*/, '') : '')));
        rows.appendChild(tr);
      });
    });
  }
  $('refresh').addEventListener('click', loadActivity);
  function runTest(path, okKey, ev) {
    var out = $('testOut'); out.textContent = t('loading');
    call('POST', path, { lang: lang }).then(function (res) {
      if (res.ok) { out.textContent = t(okKey) + (res.data && res.data.job ? ' (' + String(res.data.job).slice(0, 8) + ')' : ''); burst(ev); }
      else out.textContent = res.error || t('failed');
    });
  }
  $('testEmail').addEventListener('click', function (ev) { runTest('/api/test/email', 'testEmailOk', ev); });
  $('testFail').addEventListener('click', function (ev) { runTest('/api/test/fail', 'testFailOk', ev); });

  // ------------------------------------------------------------ delete requests (step 7)
  function day(v) { var d = new Date(v); return isNaN(d) ? '' : d.toLocaleDateString(lang, { year: 'numeric', month: 'short', day: 'numeric' }); }
  function loadDeletes() {
    return call('GET', '/api/deletes').then(function (res) {
      if (!res.ok) { showError(res.error || t('failed')); return; }
      var rows = $('delRows'); rows.textContent = '';
      if (!res.data.requests.length) { var tr0 = el('tr'), td0 = el('td', 'muted', t('noRequests')); td0.colSpan = 4; tr0.appendChild(td0); rows.appendChild(tr0); }
      res.data.requests.forEach(function (r) {
        var tr = el('tr'), who = el('td'), act = el('td');
        who.appendChild(el('div', null, r.name)); who.appendChild(el('div', 'muted', r.email));
        tr.appendChild(who); tr.appendChild(el('td', null, day(r.requested_at))); tr.appendChild(el('td', null, day(r.auto_delete_at)));
        var b1 = el('button', 'btn ghost', t('restore')); b1.type = 'button'; b1.disabled = !r.can_restore;
        b1.addEventListener('click', function (ev) { call('POST', '/api/deletes/restore', { id: r.id }).then(function (x) { if (x.ok) { toast(t('restored')); burst(ev); } else done(x, ev); loadDeletes(); }); });
        var b2 = el('button', 'danger', t('deleteNow')); b2.type = 'button'; b2.disabled = !r.can_delete;
        b2.addEventListener('click', function (ev) {
          if (!window.confirm(t('confirmDelete'))) return;
          call('POST', '/api/deletes/delete', { id: r.id }).then(function (x) { if (x.ok) { toast(t('deletedDone')); burst(ev); } else done(x, ev); loadDeletes(); });
        });
        act.appendChild(b1); act.appendChild(b2); tr.appendChild(act); rows.appendChild(tr);
      });
      var arc = $('arcRows'); arc.textContent = '';
      if (!res.data.archive.length) { var tr1 = el('tr'), td1 = el('td', 'muted', t('noArchive')); td1.colSpan = 3; tr1.appendChild(td1); arc.appendChild(tr1); }
      res.data.archive.forEach(function (a) {
        var tr = el('tr'), who = el('td');
        who.appendChild(el('div', null, a.name)); who.appendChild(el('div', 'muted', a.email));
        tr.appendChild(who); tr.appendChild(el('td', null, day(a.deleted_at))); tr.appendChild(el('td', null, day(a.purge_after)));
        arc.appendChild(tr);
      });
    });
  }

  // ------------------------------------------------------------ payments (Phase 8; the tab appears only when payments are on)
  function money(cents, cur) {
    try { return new Intl.NumberFormat(lang, { style: 'currency', currency: String(cur || 'usd').toUpperCase() }).format(cents / 100); }
    catch (e) { return (cents / 100).toFixed(2) + ' ' + String(cur || ''); }
  }
  function emptyRow(tbody, cols, key) { var tr = el('tr'), td = el('td', 'muted', t(key)); td.colSpan = cols; tr.appendChild(td); tbody.appendChild(tr); }
  function loadPayments(firstCheck) {
    return call('GET', '/api/payments').then(function (res) {
      var tabBtn = document.querySelector('.tab[data-t="payments"]');
      if (!res.ok) { if (firstCheck) { tabBtn.hidden = true; pill(); } else showError(res.error || t('failed')); return; }
      tabBtn.hidden = false; pill();
      if (firstCheck) return;
      var d = res.data, tot = $('payTotals'); tot.textContent = '';
      var sums = {};
      (d.totals_30d || []).forEach(function (x) { sums[x.currency] = (sums[x.currency] || 0) + Number(x.amount_cents); });
      Object.keys(sums).forEach(function (c) { tot.appendChild(el('span', 'chip', t('last30') + ': ' + money(sums[c], c))); });
      tot.appendChild(el('span', 'chip', t('activeSubs') + ': ' + d.active_subscriptions));
      var rows = $('payRows'); rows.textContent = '';
      if (!(d.recent || []).length) emptyRow(rows, 5, 'noPayments');
      (d.recent || []).forEach(function (r) {
        var tr = el('tr');
        tr.appendChild(el('td', null, day(r.at))); tr.appendChild(el('td', null, (TXT[lang].kinds || TXT.en.kinds)[r.kind] || r.kind));
        tr.appendChild(el('td', null, r.product || '')); tr.appendChild(el('td', 'muted', r.customer || ''));
        tr.appendChild(el('td', 'c', money(r.amount_cents, r.currency))); rows.appendChild(tr);
      });
      var pr = $('priceRows'); pr.textContent = '';
      if (!(d.prices || []).length) emptyRow(pr, 5, 'noPrices');
      (d.prices || []).forEach(function (p) {
        var tr = el('tr'), k = el('td');
        k.appendChild(el('div', null, p.key)); k.appendChild(el('div', 'muted', p.stripe_price_id));
        tr.appendChild(k); tr.appendChild(el('td', null, p.product_name));
        tr.appendChild(el('td', 'c', money(p.amount_cents, p.currency) + (p.billing_interval ? ' / ' + p.billing_interval : '')));
        tr.appendChild(el('td', null, p.grants)); tr.appendChild(el('td', null, p.active ? t('yes') : t('no')));
        tr.addEventListener('click', function () {
          $('prKey').value = p.key; $('prName').value = p.product_name; $('prStripe').value = p.stripe_price_id;
          $('prMode').value = p.mode === 'payment' ? 'payment' : p.billing_interval; $('prAmount').value = (p.amount_cents / 100).toFixed(2);
          $('prCur').value = p.currency; $('prGrants').value = p.grants; $('prActive').checked = !!p.active;
        });
        pr.appendChild(tr);
      });
      var ev = $('evRows'); ev.textContent = '';
      (d.events || []).forEach(function (x) {
        var tr = el('tr'); tr.appendChild(el('td', null, day(x.at))); tr.appendChild(el('td', null, x.type));
        tr.appendChild(el('td', 'muted', x.result + (x.livemode ? '' : ' · test'))); ev.appendChild(tr);
      });
    });
  }
  $('priceForm').addEventListener('submit', function (e) {
    e.preventDefault(); $('priceErr').textContent = '';
    var mode = $('prMode').value, amount = Math.round(Number(String($('prAmount').value).replace(',', '.')) * 100);
    var body = { key: $('prKey').value.trim(), name: $('prName').value.trim(), stripe_price: $('prStripe').value.trim(),
      mode: mode === 'payment' ? 'payment' : 'subscription', interval: mode === 'payment' ? null : mode,
      amount_cents: amount, currency: $('prCur').value.trim().toLowerCase(), grants: $('prGrants').value.trim() || $('prKey').value.trim(),
      active: $('prActive').checked };
    call('POST', '/api/prices/save', body).then(function (res) {
      if (!res.ok) { $('priceErr').textContent = res.error || t('failed'); return; }
      toast(t('priceSaved')); clearPriceForm(); loadPayments();
    });
  });
  // After a save the form starts empty again, ready for the next price (clicking a row fills it to edit).
  function clearPriceForm() {
    ['prKey', 'prName', 'prStripe', 'prAmount', 'prGrants'].forEach(function (id) { $(id).value = ''; });
    $('prMode').value = 'payment'; $('prCur').value = 'usd'; $('prActive').checked = true;
  }

  // ------------------------------------------------------------ tabs, language, start
  function showTab(name) {
    tab = name;
    all('.tab').forEach(function (b) { var on = b.dataset.t === name; b.classList.toggle('on', on); b.setAttribute('aria-selected', on ? 'true' : 'false'); });
    ['people', 'roles', 'activity', 'deletes', 'payments'].forEach(function (id) { $(id).hidden = id !== name; });
    if (name === 'activity') loadActivity();
    if (name === 'deletes') loadDeletes();
    if (name === 'payments') loadPayments();
    pill();
  }
  all('.tab').forEach(function (b) { b.addEventListener('click', function () { showTab(b.dataset.t); }); });

  function setLang(l) {
    lang = l; try { localStorage.setItem('lang', l); } catch (e) { /* private mode: fine */ }
    document.documentElement.lang = l;
    all('[data-i]').forEach(function (e) { e.textContent = t(e.dataset.i); });
    all('[data-ph]').forEach(function (e) { e.placeholder = t(e.dataset.ph); });
    all('.lang button').forEach(function (b) { b.classList.toggle('on', b.dataset.l === l); });
    renderAll(); if (tab === 'activity') loadActivity(); if (tab === 'deletes') loadDeletes(); if (tab === 'payments') loadPayments(); pill();
  }
  all('.lang button').forEach(function (b) { b.addEventListener('click', function () { setLang(b.dataset.l); }); });

  function renderAll() {
    if (data) $('me').textContent = data.me.name + ' · ' + (data.me.owner ? t('owner') : t('admin'));
    renderPeople(); renderRoles();
  }
  function load() {
    return call('GET', '/api/overview').then(function (res) {
      if (!res.ok) { if (res.status && res.status !== 401) showError(res.error || t('failed')); return; }
      showError(''); data = res.data; renderAll();
    });
  }
  window.addEventListener('resize', pill);
  $('me').textContent = t('loading');
  setLang(lang);
  load();
  loadPayments(true);                       // shows the Payments tab only if payments are on
})();
